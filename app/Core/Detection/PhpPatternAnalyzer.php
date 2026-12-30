<?php

declare(strict_types=1);

namespace HKL\Forensics\Core\Detection;

use HKL\Forensics\Internal\HklInternalProfile;
final class PhpPatternAnalyzer
{
    private SafeContext $context;
    private PhpSourceTokenizer $tokenizer;

    public function __construct(
        ?SafeContext $context = null,
        ?PhpSourceTokenizer $tokenizer = null
    ) {
        $this->context = $context
            ?? new SafeContext();
        $this->tokenizer = $tokenizer ?? new PhpSourceTokenizer();
    }

    /**
     * Analyseert één PHP-bestand.
     *
     * @return array{
     *     score:int,
     *     severity:string,
     *     confidence:int,
     *     reportable:bool,
     *     indicators:list<string>,
     *     reductions:list<string>,
     *     adjustments:list<array{
     *         type:string,
     *         points:int,
     *         label:string
     *     }>
     * }
     */
    public function analyse(
        string $relativePath,
        string $source,
        ?PhpAnalysisContext $analysisContext = null
    ): array {

        PhpAnalysisContext::assertForRuntime($analysisContext);
        $score = new DetectionScore();
        $views = $this->tokenizer->tokenizeForAnalysis($source);
        // Tokencontext sluit afzonderlijke niet-functienamen uit; de
        // regex-naamgrenzen sluiten variabele en gedeeltelijke namen uit.
        $code = $views['analysis_code'];
        $binaryEvidence = null;
        $binaryQuality = null;
        if (($analysisContext?->calibrateBinaryMarker ?? false)
            && PhpBinaryMarker::formatSignature(substr($source, 0, 16)) !== null) {
            $binaryEvidence = PhpBinaryMarker::structuredEvidence($source);
            $binaryQuality = $binaryEvidence['quality'];
        }
        $ambiguousBinary = $binaryQuality === 'ambiguous'
            && ($binaryEvidence['structure'] ?? null) === 'bounded-structure';

        if ($views['has_unparsed_short_tag']) {
            $score->add(
                $ambiguousBinary ? 10 : 35,
                $ambiguousBinary
                    ? 'Onbevestigde korte PHP-tag in begrensde binaire gegevens; handmatige controle nodig'
                    : 'Mogelijke korte PHP-openingstag buiten de geanalyseerde PHP-code; handmatige controle nodig'
            );
        }

        /*
         |----------------------------------------------------------
         | Detectieregels
         |----------------------------------------------------------
         */

        $this->detectEval(
            $code,
            $score
        );

        $this->detectAssert(
            $code,
            $score
        );

        $this->detectCommandExecution(
            $code,
            $score,
            $ambiguousBinary
        );

        $this->detectEncodingFunctions(
            $code,
            $score,
            $views
        );

        $this->detectSuperGlobals(
            $code,
            $score,
            $views
        );

        $this->detectDangerousCombinations(
            $code,
            $score,
            $views,
            $analysisContext?->includeHistoricalHklIocs ?? true,
            ($analysisContext?->calibrateUpload ?? false) && !$analysisContext->riskLocation
        );

        /*
        |----------------------------------------------------------
        | Contextcorrecties
        |----------------------------------------------------------
        */

        $isRiskLocation = $analysisContext?->riskLocation
            ?? $this->context->isRiskLocation($relativePath);

        $reduction = $analysisContext?->pathReduction
            ?? $this->context->pathScoreReduction($relativePath);

        /*
        * Een risicolocatie is een aanvullende indicator,
        * maar vormt op zichzelf geen bewijs van malware.
        */
        if ($isRiskLocation) {
            $score->add(
                25,
                'PHP-bestand bevindt zich in een mogelijke risicolocatie'
            );
        }

        /*
        * Bepaal de risicoscore vóór eventuele
        * contextuele verlaging.
        */
        $scoreBeforeReduction = $score->score();

        /*
        * Contextverlaging uitsluitend toepassen
        * bij zwakke risico-indicatoren.
        *
        * Middelmatige, hoge en kritieke scores
        * blijven volledig behouden.
        *
        * Risicolocaties krijgen geen verlaging.
        */
        if (
            !$isRiskLocation
            && !$views['has_unparsed_short_tag']
            && $reduction > 0
            && $scoreBeforeReduction > 0
            && $scoreBeforeReduction < 50
        ) {
            $appliedReduction = min(
                $reduction,
                $scoreBeforeReduction
            );

            $score->reduce(
                $appliedReduction,
                'Contextverlaging wegens gebruikelijke applicatiestructuur'
            );
        }

        $score->clamp();

                $result = [

                    'score'
                        => $score->score(),

                    'severity'
                        => $score->severity(),

                    'confidence'
                        => $score->confidence(),

                    'reportable'
                        => $score->isReportable(),

                    'indicators'
                        => $score->positiveIndicators(),

                    'reductions'
                        => $score->reductions(),

                    'adjustments'
                        => $score->adjustments(),

                ];
                if ($analysisContext?->calibrateBinaryMarker ?? false) {
                    $result['binary_marker_quality'] = $binaryQuality;
                    $result['binary_structure'] = $binaryEvidence['structure'] ?? null;
                    $result['binary_format'] = $binaryEvidence['format'] ?? null;
                    $result['binary_marker_offset'] = $binaryEvidence['offset'] ?? null;
                    $result['binary_marker_region'] = $binaryEvidence['region'] ?? null;
                }
                return $result;

    }

    /*
     |--------------------------------------------------------------------------
     | Detectiemodules
     |--------------------------------------------------------------------------
     */

    /**
     * Een PCRE-fout (bijvoorbeeld de backtrack- of geheugengrens)
     * mag bij grote bronbestanden niet als "geen match" worden uitgelegd.
     * De file-analyzer rapporteert zo'n analyse zo nodig als onvolledig.
     */
    private function checkedMatch(
        string $pattern,
        string $subject,
        ?array &$matches = null,
        int $flags = 0,
        int $offset = 0
    ): int {
        $result = func_num_args() === 2
            ? @preg_match($pattern, $subject)
            : @preg_match($pattern, $subject, $matches, $flags, $offset);
        if ($result === false) {
            throw new \RuntimeException('HKL: patrooncontrole niet volledig uitgevoerd: ' . preg_last_error_msg());
        }
        return $result;
    }

    private function checkedMatchAll(
        string $pattern,
        string $subject,
        ?array &$matches = null
    ): int {
        $result = func_num_args() === 2
            ? @preg_match_all($pattern, $subject)
            : @preg_match_all($pattern, $subject, $matches);
        if ($result === false) {
            throw new \RuntimeException('HKL: patrooncontrole niet volledig uitgevoerd: ' . preg_last_error_msg());
        }
        return $result;
    }

    /** @return list<string> */
    private function checkedSplit(string $pattern, string $subject): array
    {
        $result = @preg_split($pattern, $subject);
        if ($result === false) {
            throw new \RuntimeException('HKL: patrooncontrole niet volledig uitgevoerd: ' . preg_last_error_msg());
        }
        return $result;
    }

    /**
     * Een patroon met een letterlijk argument mag niet volledig uit een
     * gewone string komen. Het eerste teken moet echt PHP-code zijn,
     * het benoemde literal moet bij een echte stringopening beginnen,
     * en eventueel benoemde input moet ook in PHP-code aanwezig zijn.
     *
     * Alle weergaven hebben dezelfde byteposities.
     */
    private function matchesLiteralPattern(
        string $pattern,
        array $views
    ): bool {
        $text = $views['without_comments'];
        $code = $views['analysis_code'];
        $offset = 0;
        $length = strlen($text);

        while ($offset < $length
            && $this->checkedMatch($pattern, $text, $match, PREG_OFFSET_CAPTURE, $offset) === 1
        ) {
            $start = $match[0][1];
            $literalOffset = $match['literal'][1] ?? -1;
            $inputMatches = true;

            if (isset($match['input']) && $match['input'][1] >= 0) {
                [$input, $inputOffset] = $match['input'];
                $inputMatches = substr($code, $inputOffset, strlen($input)) === $input;
            }

            if ($start >= 0
                && isset($code[$start], $text[$start])
                && $code[$start] === $text[$start]
                && $code[$start] !== ' '
                && isset($views['literal_openings'][$literalOffset])
                && $inputMatches
            ) {
                return true;
            }

            // Een ongeldige match kan een echte latere match overlappen.
            $offset = $start + 1;
        }

        return false;
    }

    /**
     * Tekstsignalen die een werkelijk PHP-stringtoken vereisen.
     */
    private function hasStringPattern(
        string $pattern,
        array $views
    ): bool {
        foreach ($views['literal_tokens'] as $literal) {
            if ($this->checkedMatch($pattern, $literal) === 1) {
                return true;
            }
        }

        foreach ($views['strings'] as $entry) {
            if ($this->checkedMatch($pattern, $entry['text']) === 1) {
                return true;
            }
        }

        return false;
    }

    private function detectEval(
    string $source,
    DetectionScore $score
    ): void {
        if (
            $this->checkedMatch(
                '/(?<![A-Za-z0-9_$\x80-\xff])eval\s*\(/i',
                $source
            ) !== 1
        ) {
            return;
        }

        /*
        * Zeer gevaarlijk:
        * gebruikersinvoer wordt direct of kort daarna
        * aan eval() doorgegeven.
        */
        if (
            $this->checkedMatch(
                '/(?<![A-Za-z0-9_$\x80-\xff])eval\s*\(\s*'
                . '(?:'
                . '\$_(?:GET|POST|REQUEST|COOKIE|FILES)'
                . '|'
                . '(?:base64_decode|gzinflate|gzuncompress|'
                . 'str_rot13|urldecode|rawurldecode)\s*\('
                . ')/is',
                $source
            ) === 1
        ) {
            $score->add(
                110,
                'eval() gebruikt met gebruikersinvoer of gedecodeerde inhoud'
            );

            return;
        }

        /*
        * Gevaarlijke gegevensstroom:
        * eerst een superglobal opslaan in een variabele
        * en daarna die variabele evalueren.
        */
        if (
            $this->checkedMatch(
                '/\$([A-Za-z_][A-Za-z0-9_]*)\s*=\s*'
                . '\$_(?:GET|POST|REQUEST|COOKIE)'
                . '[^;]*;'
                . '.{0,1000}?'
                . '(?<![A-Za-z0-9_$\x80-\xff])eval\s*\(\s*\$\1\s*\)/is',
                $source
            ) === 1
        ) {
            $score->add(
                105,
                'Gebruikersinvoer via een variabele gekoppeld aan eval()'
            );

            return;
        }

        /*
        * Dynamische eval met variabele inhoud.
        * Dit is relevant, maar niet automatisch malware.
        */
        if (
            $this->checkedMatch(
                '/(?<![A-Za-z0-9_$\x80-\xff])eval\s*\(\s*\$[A-Za-z_][A-Za-z0-9_]*\s*\)/i',
                $source
            ) === 1
        ) {
            $score->add(
                45,
                'eval() gebruikt met dynamische variabele inhoud'
            );

            return;
        }

        /*
        * Een letterlijke string in eval() kan voorkomen
        * in parsers, codegenerators en tests.
        */
        if (
            $this->checkedMatch(
                '/(?<![A-Za-z0-9_$\x80-\xff])eval\s*\(\s*[\'"]/i',
                $source
            ) === 1
        ) {
            $score->add(
                18,
                'eval() gebruikt met letterlijke code'
            );

            return;
        }

        /*
        * Algemene eval-detectie.
        * Bewust lage score om normale parsercode niet
        * direct als malware aan te merken.
        */
        $score->add(
            25,
            'eval() aangetroffen'
        );
    }

    private function detectAssert(
    string $source,
    DetectionScore $score
    ): void {
        if (
            $this->checkedMatch(
                '/(?<![A-Za-z0-9_$\x80-\xff])assert\s*\(/i',
                $source
            ) !== 1
        ) {
            return;
        }

        /*
        * Gebruikersinvoer direct in assert().
        * In oudere PHP-versies kon assert met strings
        * als uitvoerbare code functioneren.
        */
        if (
            $this->checkedMatch(
                '/(?<![A-Za-z0-9_$\x80-\xff])assert\s*\(\s*'
                . '\$_(?:GET|POST|REQUEST|COOKIE|FILES)/is',
                $source
            ) === 1
        ) {
            $score->add(
                100,
                'assert() rechtstreeks gekoppeld aan gebruikersinvoer'
            );

            return;
        }

        /*
        * Gedecodeerde of gedecomprimeerde inhoud in assert().
        */
        if (
            $this->checkedMatch(
                '/(?<![A-Za-z0-9_$\x80-\xff])assert\s*\(\s*'
                . '(?:base64_decode|gzinflate|gzuncompress|'
                . 'str_rot13|urldecode|rawurldecode)\s*\(/is',
                $source
            ) === 1
        ) {
            $score->add(
                90,
                'assert() gebruikt met gedecodeerde of verborgen inhoud'
            );

            return;
        }

        /*
        * Superglobal via variabele naar assert().
        */
        if (
            $this->checkedMatch(
                '/\$([A-Za-z_][A-Za-z0-9_]*)\s*=\s*'
                . '\$_(?:GET|POST|REQUEST|COOKIE)'
                . '[^;]*;'
                . '.{0,1000}?'
                . '(?<![A-Za-z0-9_$\x80-\xff])assert\s*\(\s*\$\1\s*\)/is',
                $source
            ) === 1
        ) {
            $score->add(
                95,
                'Gebruikersinvoer via een variabele gekoppeld aan assert()'
            );

            return;
        }

        /*
        * Een stringargument kan veiligheidsrelevant zijn,
        * maar kan ook legitiem zijn.
        */
        if (
            $this->checkedMatch(
                '/(?<![A-Za-z0-9_$\x80-\xff])assert\s*\(\s*[\'"]/i',
                $source
            ) === 1
        ) {
            $score->add(
                35,
                'assert() gebruikt met een stringargument'
            );

            return;
        }

        /*
        * Normale programmeerasserties, bijvoorbeeld:
        *
        * assert($expected === $actual);
        * assert($value !== null);
        *
        * krijgen slechts een zeer lage score en zullen door
        * normale MediaWiki-context onder de meldingsgrens zakken.
        */
        $score->add(
            8,
            'Normale programmeerassertie aangetroffen'
        );
    }

    private function detectCommandExecution(
    string $source,
    DetectionScore $score,
    bool $ambiguousBinary = false
    ): void {

        // Backticks zijn in PHP een uitvoerconstructie. De analyseweergave
        // bevat de echte delimiters, maar geen backticks uit gewone tekst.
        if (str_contains($source, '`')) {
            $containsInput = false;
            $this->checkedMatchAll('/`[^`]*(?:`|$)/s', $source, $commands);
            foreach ($commands[0] ?? [] as $command) {
                if ($this->checkedMatch('/\$_(?:GET|POST|REQUEST|COOKIE|FILES)/i', $command) === 1) {
                    $containsInput = true;
                    break;
                }
            }

            $score->add(
                $containsInput ? 100 : ($ambiguousBinary ? 10 : 45),
                $containsInput
                    ? 'Backtick-uitvoering bevat gebruikersinvoer'
                    : ($ambiguousBinary ? 'Onbevestigde backtick in begrensde binaire gegevens'
                        : 'PHP-backtick-uitvoering aangetroffen')
            );
        }

        $functions = [

            'exec',
            'shell_exec',
            'system',
            'passthru',
            'proc_open',
            'popen',

        ];

        foreach ($functions as $function) {

            if (
                $this->checkedMatch(
                    '/(?<![A-Za-z0-9_$\x80-\xff])'
                    . preg_quote($function, '/')
                    . '\s*\(/i',
                    $source
                ) !== 1
            ) {
                continue;
            }

            /*
            * Gebruikersinvoer rechtstreeks
            * naar een systeemcommando.
            */

            if (

                $this->checkedMatch(

                    '/(?<![A-Za-z0-9_$\x80-\xff])'
                    . preg_quote($function, '/')
                    . '\s*\('
                    . '[^;]{0,300}?'
                    . '\$_(?:GET|POST|REQUEST|COOKIE|FILES)'
                    . '/is',

                    $source

                ) === 1

            ) {

                $score->add(

                    100,

                    $function
                    . '() gebruikt met gebruikersinvoer'

                );

                continue;

            }

            /*
            * base64_decode()
            * gecombineerd met command execution.
            */

            if (

                $this->checkedMatch(

                    '/(?<![A-Za-z0-9_$\x80-\xff])'
                    . preg_quote($function, '/')
                    . '\s*\('
                    . '[^;]{0,300}?'
                    . '(?<![A-Za-z0-9_$\x80-\xff])(?:base64_decode|gzinflate|gzuncompress|str_rot13)\s*\('
                    . '/is',

                    $source

                ) === 1

            ) {

                $score->add(

                    90,

                    $function
                    . '() gebruikt met gedecodeerde inhoud'

                );

                continue;

            }

            /*
            * Variabele opdracht.
            */

            if (

                $this->checkedMatch(

                    '/(?<![A-Za-z0-9_$\x80-\xff])'
                    . preg_quote($function, '/')
                    . '\s*\(\s*\$/i',

                    $source

                ) === 1

            ) {

                $score->add(

                    35,

                    $function
                    . '() gebruikt met variabele opdracht'

                );

                continue;

            }

            /*
            * Gewone systeemaanroep.
            */

            $score->add(

                15,

                $function
                . '() aangetroffen'

            );

        }

    }

    private function detectEncodingFunctions(
    string $source,
    DetectionScore $score,
    array $views
    ): void {
        $decoders = [
            'base64_decode' => 8,
            'gzinflate' => 10,
            'gzuncompress' => 10,
            'gzdecode' => 8,
            'str_rot13' => 12,
            'urldecode' => 3,
            'rawurldecode' => 3,
            'hex2bin' => 5,
            'pack' => 3,
        ];

        $detectedFunctions = [];

        /*
        * Losse decodeerfuncties zijn zwakke indicatoren.
        * Begrens hun gezamenlijke bijdrage aan de risicoscore.
        */
        $detectedFunctions = [];
        $decoderScore = 0;

        foreach ($decoders as $function => $points) {
            if (
                $this->checkedMatch(
                    '/(?<![A-Za-z0-9_$\x80-\xff])'
                    . preg_quote($function, '/')
                    . '\s*\(/i',
                    $source
                ) !== 1
            ) {
                continue;
            }

            $detectedFunctions[] = $function . '()';
            $decoderScore += $points;
        }

        if ($decoderScore > 0) {
            $score->add(
                min($decoderScore, 20),
                'Decodeer- of conversiefuncties aangetroffen: '
                . implode(', ', $detectedFunctions)
            );
        }

        /*
        * Geneste obfuscatie, bijvoorbeeld:
        *
        * eval(gzinflate(base64_decode(...)));
        * gzinflate(base64_decode(...));
        */
        if (
            $this->checkedMatch(
                '/(?<![A-Za-z0-9_$\x80-\xff])(?:gzinflate|gzuncompress|gzdecode|str_rot13)'
                . '\s*\(\s*'
                . '(?:base64_decode|hex2bin|pack)'
                . '\s*\(/is',
                $source
            ) === 1
        ) {
            $score->add(
                55,
                'Geneste decoding of decompressie aangetroffen'
            );
        }

        /*
        * Zeer lange gecodeerde string als argument van een
        * decoder. Dit komt vaak voor in verborgen payloads.
        */
        if (
            $this->matchesLiteralPattern(
                '/(?<![A-Za-z0-9_$\x80-\xff])(?:base64_decode|gzinflate|gzuncompress|'
                . 'gzdecode|str_rot13|hex2bin)'
                . '\s*\(\s*(?<literal>[\'"]'
                . '[A-Za-z0-9+\/=_%-]{300,}'
                . '[\'"])\s*\)/is',
                $views
            )
        ) {
            $score->add(
                70,
                'Zeer lange gecodeerde payload aangetroffen'
            );
        }

        /*
        * Lange hexadecimale payload.
        */
        if (
            $this->hasStringPattern(
                '/^[\'"][0-9a-f]{500,}[\'"]$/iD',
                $views
            )
        ) {
            $score->add(
                50,
                'Zeer lange hexadecimale tekenreeks aangetroffen'
            );
        }

        /*
        * Variabelen met veel aaneengeschakelde gecodeerde
        * fragmenten worden vaak gebruikt om signatures te ontwijken.
        */
        if (
            $this->matchesLiteralPattern(
                '/\$[A-Za-z_][A-Za-z0-9_]*\s*=\s*'
                . '(?<literal>[\'"][A-Za-z0-9+\/=_%-]{40,}[\'"])(?:\s*\.\s*[\'"][A-Za-z0-9+\/=_%-]{40,}[\'"]){3,}'
                . '/is',
                $views
            )
        ) {
            $score->add(
                55,
                'Gecodeerde payload verdeeld over meerdere tekstfragmenten'
            );
        }

        /*
        * Dynamische functienaam na decoding, bijvoorbeeld:
        *
        * $f = base64_decode('...');
        * $f($payload);
        */
        if (
            $this->checkedMatch(
                '/\$([A-Za-z_][A-Za-z0-9_]*)\s*=\s*'
                . '(?:base64_decode|str_rot13|hex2bin)\s*\([^;]+;'
                . '.{0,500}?'
                . '\$\1\s*\(/is',
                $source
            ) === 1
        ) {
            $score->add(
                80,
                'Gedecodeerde tekst gebruikt als dynamische functienaam'
            );
        }
    }

    private function detectSuperGlobals(
    string $source,
    DetectionScore $score,
    array $views
    ): void {
        $superGlobalPattern =
            '\$_(?:GET|POST|REQUEST|COOKIE|FILES|SERVER)';

        if (
            $this->checkedMatch(
                '/' . $superGlobalPattern . '/i',
                $source
            ) !== 1
        ) {
            return;
        }

        /*
        * Alleen aanwezigheid van gebruikersinvoer is normaal
        * in een webapplicatie en levert daarom geen punten op.
        */

        /*
        * Variabele functienaam rechtstreeks afkomstig uit
        * gebruikersinvoer:
        *
        * $_POST['function']($_POST['argument']);
        */
        if (
            $this->checkedMatch(
                '/'
                . $superGlobalPattern
                . '\s*\[[^\]]+\]\s*\(/is',
                $source
            ) === 1
        ) {
            $score->add(
                100,
                'Gebruikersinvoer gebruikt als dynamische functienaam'
            );
        }

        /*
        * Gebruikersinvoer wordt eerst opgeslagen en daarna
        * als functie aangeroepen.
        */
        if (
            $this->checkedMatch(
                '/\$([A-Za-z_][A-Za-z0-9_]*)\s*=\s*'
                . $superGlobalPattern
                . '[^;]*;'
                . '.{0,1000}?'
                . '\$\1\s*\(/is',
                $source
            ) === 1
        ) {
            $score->add(
                95,
                'Gebruikersinvoer via variabele gebruikt als functie'
            );
        }

        /*
        * Dynamische include of require vanuit gebruikersinvoer.
        */
        if (
            $this->checkedMatch(
                '/(?<![A-Za-z0-9_$\x80-\xff])(?:include|include_once|require|require_once)'
                . '\s*\(?\s*'
                . $superGlobalPattern
                . '/is',
                $source
            ) === 1
        ) {
            $score->add(
                100,
                'Gebruikersinvoer rechtstreeks gekoppeld aan include of require'
            );
        }

        /*
        * Gebruikersinvoer naar bestandswijziging.
        */
        if (
            $this->checkedMatch(
                '/(?<![A-Za-z0-9_$\x80-\xff])(?:file_put_contents|fwrite|unlink|rename|copy)'
                . '\s*\('
                . '[^;]{0,300}?'
                . $superGlobalPattern
                . '/is',
                $source
            ) === 1
        ) {
            $score->add(
                65,
                'Gebruikersinvoer gekoppeld aan bestandsbewerking'
            );
        }

        /*
        * Gebruikersinvoer naar callbackfuncties die willekeurige
        * functies kunnen uitvoeren.
        */
        if (
            $this->checkedMatch(
                '/(?<![A-Za-z0-9_$\x80-\xff])(?:call_user_func|call_user_func_array)'
                . '\s*\('
                . '[^;]{0,300}?'
                . $superGlobalPattern
                . '/is',
                $source
            ) === 1
        ) {
            $score->add(
                85,
                'Gebruikersinvoer gekoppeld aan dynamische callback'
            );
        }

        /*
        * Variabele callback waarbij de functienaam eerder uit
        * gebruikersinvoer kwam.
        */
        if (
            $this->checkedMatch(
                '/\$([A-Za-z_][A-Za-z0-9_]*)\s*=\s*'
                . $superGlobalPattern
                . '[^;]*;'
                . '.{0,1000}?'
                . '(?<![A-Za-z0-9_$\x80-\xff])call_user_func(?:_array)?\s*\(\s*\$\1/is',
                $source
            ) === 1
        ) {
            $score->add(
                90,
                'Gebruikersgestuurde variabele gebruikt als callback'
            );
        }

        /*
        * Superglobal gekoppeld aan decoding. Dit is op zichzelf
        * nog geen malware, maar wel een relevant signaal.
        */
        if (
            $this->checkedMatch(
                '/(?<![A-Za-z0-9_$\x80-\xff])(?:base64_decode|gzinflate|gzuncompress|'
                . 'gzdecode|str_rot13|hex2bin)'
                . '\s*\('
                . '[^;]{0,300}?'
                . $superGlobalPattern
                . '/is',
                $source
            ) === 1
        ) {
            $score->add(
                45,
                'Gebruikersinvoer wordt gedecodeerd of gedecomprimeerd'
            );
        }

        /*
        * Onveilige preg_replace /e-constructie in oudere code.
        */
        if (
            $this->matchesLiteralPattern(
                '/(?<![A-Za-z0-9_$\x80-\xff])preg_replace\s*\(\s*'
                . '(?<literal>[\'"][^\'"]*\/e[a-z]*[\'"])'
                . '.{0,500}?'
                . '(?<input>' . $superGlobalPattern . ')'
                . '/is',
                $views
            )
        ) {
            $score->add(
                100,
                'Gebruikersinvoer gekoppeld aan preg_replace met /e'
            );
        }
    }

    private function detectDangerousCombinations(
        string $source,
        DetectionScore $score,
        array $views,
        bool $includeHistoricalHklIocs,
        bool $calibrateUpload
    ): void {

       /*
        * Aanvullende risico-indicator voor code-uitvoering
        * in combinatie met meerdere geneste decodeerlagen.
        *
        * Enkelvoudige decoding wordt al beoordeeld
        * door detectEval() en detectAssert().
        */
        if (
            $this->checkedMatch(
                '~(?<![A-Za-z0-9_$\x80-\xff])eval\s*\(\s*'
                . '(?:gzinflate|gzuncompress|gzdecode|str_rot13)'
                . '\s*\(\s*'
                . '(?:base64_decode|hex2bin|pack)'
                . '\s*\(~is',
                $source
            ) === 1
        ) {
            $score->add(
                20,
                'Code-uitvoering gecombineerd met geneste obfuscatie'
            );
        }

        /*
        * Command execution met gebruikersinvoer, ook wanneer
        * de invoer eerst via een variabele loopt.
        */
        if (
            $this->checkedMatch(
                '/\$([A-Za-z_][A-Za-z0-9_]*)\s*=\s*'
                . '\$_(?:GET|POST|REQUEST|COOKIE|FILES)'
                . '[^;]*;'
                . '.{0,1500}?'
                . '(?<![A-Za-z0-9_$\x80-\xff])(?:exec|shell_exec|system|passthru|proc_open|popen)'
                . '\s*\([^)]*\$\1/is',
                $source
            ) === 1
        ) {
            $score->add(
                95,
                'Gebruikersinvoer via variabele gekoppeld aan systeemcommando'
            );
        }

        /*
        * Dynamische functie-uitvoering met gedecodeerde functienaam.
        *
        * Bijvoorbeeld:
        * $f = base64_decode('...');
        * $f($_POST['x']);
        */
        if (
            $this->checkedMatch(
                '/\$([A-Za-z_][A-Za-z0-9_]*)\s*=\s*'
                . '(?:base64_decode|str_rot13|hex2bin)\s*\([^;]+;'
                . '.{0,1000}?'
                . '\$\1\s*\(\s*'
                . '\$_(?:GET|POST|REQUEST|COOKIE|FILES)/is',
                $source
            ) === 1
        ) {
            $score->add(
                110,
                'Gedecodeerde dynamische functie aangeroepen met gebruikersinvoer'
            );
        }

        /*
        * Bestandsupload gecombineerd met uitvoerbare extensie.
        */
        if (
            $this->checkedMatch(
                '/(?<![A-Za-z0-9_$\x80-\xff])move_uploaded_file\s*\(/i',
                $source
            ) === 1
            && $this->hasStringPattern(
                '/\.(?:php|phtml|phar|php5|php7|php8)[\'"]$/iD',
                $views
            )
        ) {
            $unresolvedCooccurrence = $calibrateUpload
                && !PhpUploadEvidence::hasCorrelatedDestination($views);
            $score->add(
                $unresolvedCooccurrence ? 60 : 80,
                $unresolvedCooccurrence
                    ? 'Uploadfunctie en uitvoerbare extensietekst aanwezig; doelpadrelatie niet vastgesteld'
                    : 'Uploadfunctionaliteit gecombineerd met uitvoerbare PHP-extensie'
            );
        }

       /*
        * Detecteer een PHP-openingstag binnen een
        * letterlijke string die aan een schrijffunctie
        * wordt doorgegeven.
        *
        * Dit is een heuristisch signaal en geen bewijs
        * van kwaadaardige code.
        */
        if (
            $this->matchesLiteralPattern(
                '~(?<![A-Za-z0-9_$\x80-\xff])(?:file_put_contents|fwrite)\s*\('
                . '\s*[^,;]{1,300},\s*'
                . '(?<literal>[\'"]\s*<\?(?:php\b|=))~i',
                $views
            )
        ) {
            $score->add(
                35,
                'Schrijffunctie ontvangt een letterlijke PHP-codefragment'
            );
        }

       /*
        * Opgehaalde inhoud rechtstreeks doorgeven
        * aan een code-uitvoerende constructie.
        */
        if (
            $this->checkedMatch(
                '~(?<![A-Za-z0-9_$\x80-\xff])eval\s*\(\s*'
                . '(?:file_get_contents|curl_exec)'
                . '\s*\(~i',
                $source
            ) === 1
        ) {
            $score->add(
                100,
                'Opgehaalde inhoud rechtstreeks gekoppeld aan eval()'
            );
        }

        /*
        * Opgehaalde inhoud via een variabele
        * doorgeven aan eval().
        *
        * Dit is een vermoedelijke gegevensstroom,
        * geen volledig bewezen gegevensstroom.
        */
        if (
            $this->checkedMatch(
                '~\$([A-Za-z_][A-Za-z0-9_]*)\s*=\s*'
                . '(?:file_get_contents|curl_exec)'
                . '\s*\([^;]*\)\s*;'
                . '.{0,500}?'
                . '(?<![A-Za-z0-9_$\x80-\xff])eval\s*\(\s*\$\1\s*\)~s',
                $source
            ) === 1
        ) {
            $score->add(
                85,
                'Opgehaalde inhoud via variabele gekoppeld aan eval()'
            );
        }

        /*
        * Externe URL rechtstreeks gebruiken
        * in include of require.
        */
        if (
            $this->matchesLiteralPattern(
                '~(?<![A-Za-z0-9_$\x80-\xff])(?:include|include_once|require|require_once)'
                . '\s*\(?\s*(?<literal>[\'"]https?://)~i',
                $views
            )
        ) {
            $score->add(
                90,
                'Externe URL rechtstreeks gekoppeld aan include of require'
            );
        }

        /*
        * Herkenning van user-agents en zoekmachines.
        *
        * Deze combinatie is op zichzelf niet verdacht.
        */
        $hasUserAgent = $this->checkedMatch(
            '~\bHTTP_USER_AGENT\b~i',
            $views['without_comments']
        ) === 1;

        $hasBotDetection = $this->checkedMatch(
            '~\b(?:googlebot|bingbot|yandexbot|baiduspider|'
            . 'duckduckbot|slurp|crawler|spider|bot)\b~i',
            $views['without_comments']
        ) === 1;

        /*
        * Ophalen van inhoud vanaf een letterlijke
        * externe HTTP- of HTTPS-locatie.
        */
        $hasRemoteContent = $this->matchesLiteralPattern(
            '~(?<![A-Za-z0-9_$\x80-\xff])(?:file_get_contents|fopen|curl_init)'
            . '\s*\(\s*(?<literal>[\'"]https?://)~i',
            $views
        );

        /*
        * Doorsturen naar een externe locatie.
        */
        $hasExternalRedirect = $this->matchesLiteralPattern(
            '~(?<![A-Za-z0-9_$\x80-\xff])header\s*\(\s*(?<literal>[\'"]'
            . 'Location:\s*https?://)~i',
            $views
        );

        /*
        * Mogelijke cloaking in combinatie met
        * het ophalen van externe inhoud.
        */
        if (
            $hasUserAgent
            && $hasBotDetection
            && $hasRemoteContent
        ) {
            $score->add(
                45,
                'Mogelijke cloaking: robotherkenning gecombineerd '
                . 'met het ophalen van externe inhoud'
            );
        }

        /*
        * Mogelijke cloaking in combinatie met
        * een externe redirect.
        */
        if (
            $hasUserAgent
            && $hasBotDetection
            && $hasExternalRedirect
        ) {
            $score->add(
                60,
                'Mogelijke cloaking: robotherkenning gecombineerd '
                . 'met een externe redirect'
            );
        }

        if ($includeHistoricalHklIocs && HklInternalProfile::matchesHistoricalContent($views['original'])) {
            $score->add(180, HklInternalProfile::historicalLabel());
        }

        /*
        * Veelgebruikte webshellmerken. We gebruiken hier duidelijke
        * woordgrenzen en herkenbare UI-termen om toevallige matches
        * zoals "password" of taaltekst te voorkomen.
        */
        if (
            $this->checkedMatch(
                '/\b(?:FilesMan|IndoXploit|AnonymousFox|b374k)\b'
                . '|(?:\bWSO\b.{0,80}\bShell\b)'
                . '|(?:\bC99\b.{0,80}\bShell\b)'
                . '|(?:\bR57\b.{0,80}\bShell\b)'
                . '|(?:Alfa\s*Shell)/is',
                $views['original']
            ) === 1
        ) {
            $score->add(
                140,
                'Herkenbare webshellnaam of webshellinterface aangetroffen (tekstueel signaal)'
            );
        }

       /*
        * Controleer of meerdere risicofuncties
        * daadwerkelijk op dezelfde zeer lange regel staan.
        */
        $lines = $this->checkedSplit('/\r\n|\n|\r/', $source);

        if (is_array($lines)) {
            foreach ($lines as $line) {

                if (strlen($line) < 5000) {
                    continue;
                }

                $dangerousFunctionCount = $this->checkedMatchAll(
                    '/(?<![A-Za-z0-9_$\x80-\xff])(?:eval|assert|base64_decode|gzinflate|'
                    . 'shell_exec|system|passthru|proc_open|popen)'
                    . '\s*\(/i',
                    $line
                );

                if (
                    is_int($dangerousFunctionCount)
                    && $dangerousFunctionCount >= 2
                ) {
                    $score->add(
                        35,
                        'Zeer lange coderegel bevat meerdere risicofuncties'
                    );

                    break;
                }
            }
        }

    }

}
