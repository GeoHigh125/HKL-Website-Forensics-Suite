<?php

declare(strict_types=1);

namespace HKL\Forensics\Core\Detection;

final class PhpSourceTokenizer
{
    public function __construct(
        private readonly bool $isolatedProcess = false
    ) {
    }

    /**
     * @return array{original:string,without_comments:string,code_only:string,
     * strings:list<array{text:string,line:int,offset:int}>,
     * analysis_code:string,literal_openings:array<int,true>,
     * has_unparsed_short_tag:bool,literal_tokens:list<string>}
     */
    public function tokenize(string $source): array
    {
        return $this->buildViews($source, true);
    }

    /**
     * De analyzer heeft de historische code_only-weergave niet nodig.
     * De overige weergaven en byteposities blijven identiek.
     *
     * @return array<string, mixed>
     */
    public function tokenizeForAnalysis(string $source): array
    {
        return $this->buildViews($source, false);
    }

    /** @return array<string, mixed> */
    private function buildViews(string $source, bool $includeCodeOnly): array
    {
        PhpAnalysisLimits::assertTokenizationAllowed(
            strlen($source),
            $this->isolatedProcess
        );

        $withoutComments = '';
        $codeOnly = '';
        $strings = [];
        $analysisCode = '';
        $literalOpenings = [];
        $literalTokens = [];
        $hasUnparsedShortTag = false;
        $offset = 0;
        $line = 1;
        $quoted = null;
        $interpolationDepth = 0;
        $nestedQuote = null;
        $stringStart = 0;
        $stringLine = 1;
        $stringText = '';

        // Alleen kleine, lopende lexerstatus; geen tweede tokenlijst.
        // Ook in de begrensde worker van bestand 6c blijven de posities
        // van alle bestaande weergaven daardoor ongewijzigd.
        $previousSignificantId = null;
        $functionNameExpected = false;
        $attributeDepth = 0;
        $attributeNameExpected = false;

        foreach (token_get_all($source) as $token) {
            $id = is_array($token) ? $token[0] : null;
            $text = is_array($token) ? $token[1] : $token;
            $hidden = in_array($id, [T_COMMENT, T_DOC_COMMENT, T_INLINE_HTML], true);
            $masked = $hidden ? self::mask($text) : null;
            $withoutComments .= $hidden ? $masked : $text;

            // Voor de bestaande naamgebaseerde risicoregels:
            // een methode, declaratie, constructor of attribuutnaam is
            // geen rechtstreekse aanroep van een globale PHP-functie.
            // Alleen de naam wordt gemaskeerd, nooit de argumenten of body.
            $callProjection = self::projectCallName(
                $id,
                $text,
                $previousSignificantId,
                $functionNameExpected,
                $attributeNameExpected
            );

            // Houd trivia buiten de syntactische context. PHP 8 maakt van
            // '&' soms een afzonderlijk ampersand-token; de tekst blijft '&'.
            if (!in_array($id, [T_WHITESPACE, T_COMMENT, T_DOC_COMMENT], true)) {
                if ($id === T_FUNCTION) {
                    $functionNameExpected = true;
                } elseif ($functionNameExpected && $text !== '&') {
                    // Ook de '(' van een anonieme functie beëindigt dit.
                    $functionNameExpected = false;
                }

                if ($id === T_ATTRIBUTE) {
                    $attributeDepth = $attributeDepth > 0 ? $attributeDepth + 1 : 1;
                    $attributeNameExpected = true;
                } elseif ($attributeDepth > 0) {
                    $attributeNameExpected = false;
                    if ($id === null && in_array($text, ['(', '[', '{'], true)) {
                        ++$attributeDepth;
                    } elseif ($id === null && in_array($text, [')', ']', '}'], true)) {
                        --$attributeDepth;
                    } elseif ($id === null && $text === ',' && $attributeDepth === 1) {
                        $attributeNameExpected = true;
                    }
                }
                $previousSignificantId = $id;
            }

            // Aanvullende analyseweergave: behoud echte PHP-tokens,
            // ook binnen interpolatie, maar nooit de gewone stringtekst.
            // Behoud byteposities en stringgrenzen voor de detectieregels.
            if ($id === T_CONSTANT_ENCAPSED_STRING) {
                $literalTokens[] = $text;
                $quoteOffset = strspn($text, 'bB');
                $projection = ($masked ??= self::mask($text));
                if (isset($text[$quoteOffset]) && in_array($text[$quoteOffset], ["'", '"'], true)) {
                    $literalOpenings[$offset + $quoteOffset] = true;
                    $projection[$quoteOffset] = $text[$quoteOffset];
                    $last = strlen($text) - 1;
                    if ($last > $quoteOffset && $text[$last] === $text[$quoteOffset]) {
                        $projection[$last] = $text[$last];
                    }
                }
                $analysisCode .= $projection;
            } elseif ($id === T_START_HEREDOC || $id === T_END_HEREDOC) {
                // Behoud een grens, zodat regels niet door een string heen
                // direct aangrenzende expressies veronderstellen.
                $projection = ($masked ??= self::mask($text));
                if ($projection !== '') {
                    $projection[0] = '"';
                }
                $analysisCode .= $projection;
            } elseif ($hidden || $id === T_ENCAPSED_AND_WHITESPACE) {
                $analysisCode .= ($masked ??= self::mask($text));
            } else {
                $analysisCode .= $callProjection ?? $text;
            }

            // <? zonder php/= kan op een andere server uitvoerbaar zijn.
            // Meld een niet-geanalyseerde korte tag als de lexer hem als HTML ziet.
            if ($id === T_INLINE_HTML) {
                $shortTagResult = preg_match('~<\?(?!php\b|=|xml\b)~i', $text);
                if ($shortTagResult === false) {
                    throw new \RuntimeException('HKL: korte-tagcontrole niet volledig uitgevoerd.');
                }
                if ($shortTagResult === 1) {
                    $hasUnparsedShortTag = true;
                }
            }

            if ($id === null && $text === '"'
                && ($quoted === null
                    || ($interpolationDepth > 0 && $nestedQuote === null))
            ) {
                $literalOpenings[$offset] = true;
            }

            if ($quoted !== null) {
                $stringText .= $text;
                if ($includeCodeOnly) {
                    $codeOnly .= ($masked ??= self::mask($text));
                }
                $closed = false;
                if ($quoted === 'heredoc') {
                    $closed = $id === T_END_HEREDOC;
                } elseif ($nestedQuote !== null) {
                    if ($id === null && $text === $nestedQuote) {
                        $nestedQuote = null;
                    }
                } elseif ($id === T_CURLY_OPEN || $id === T_DOLLAR_OPEN_CURLY_BRACES) {
                    ++$interpolationDepth;
                } elseif ($interpolationDepth > 0) {
                    if ($id === null && $text === '{') {
                        ++$interpolationDepth;
                    } elseif ($id === null && $text === '}') {
                        --$interpolationDepth;
                    } elseif ($id === null && in_array($text, ['"', '`'], true)) {
                        $nestedQuote = $text;
                    }
                } else {
                    $closed = $id === null && $text === $quoted;
                }
                if ($closed) {
                    $strings[] = ['text' => $stringText, 'line' => $stringLine, 'offset' => $stringStart];
                    $quoted = null;
                    $stringText = '';
                }
            } elseif ($id === T_START_HEREDOC || ($id === null && in_array($text, ['"', '`'], true))) {
                $quoted = $id === T_START_HEREDOC ? 'heredoc' : $text;
                $interpolationDepth = 0;
                $nestedQuote = null;
                $stringStart = $offset;
                $stringLine = $line;
                $stringText = $text;
                if ($includeCodeOnly) {
                    $codeOnly .= ($masked ??= self::mask($text));
                }
            } elseif ($id === T_CONSTANT_ENCAPSED_STRING || $id === T_ENCAPSED_AND_WHITESPACE) {
                $strings[] = ['text' => $text, 'line' => $line, 'offset' => $offset];
                if ($includeCodeOnly) {
                    $codeOnly .= ($masked ??= self::mask($text));
                }
            } else {
                if ($includeCodeOnly) {
                    $codeOnly .= $hidden ? ($masked ??= self::mask($text)) : $text;
                }
            }
            $offset += strlen($text);
            $line += substr_count($text, "\n");
        }
        if ($quoted !== null) {
            $strings[] = ['text' => $stringText, 'line' => $stringLine, 'offset' => $stringStart];
        }
        $result = ['original' => $source, 'without_comments' => $withoutComments,
            'strings' => $strings,
            'analysis_code' => $analysisCode,
            'literal_openings' => $literalOpenings,
            'literal_tokens' => $literalTokens,
            'has_unparsed_short_tag' => $hasUnparsedShortTag];
        if ($includeCodeOnly) {
            // Behoud de oorspronkelijke volgorde voor bestaande gebruikers.
            $result = ['original' => $source, 'without_comments' => $withoutComments,
                'code_only' => $codeOnly, 'strings' => $strings,
                'analysis_code' => $analysisCode,
                'literal_openings' => $literalOpenings,
                'literal_tokens' => $literalTokens,
                'has_unparsed_short_tag' => $hasUnparsedShortTag];
        }

        return $result;
    }

    /**
     * Verwijder uitsluitend naamverwarring uit de analyseprojectie.
     * De oorspronkelijke tekst en letterlijke argumenten blijven intact.
     *
     * Expliciete namen met meerdere namespacecomponenten verwijzen niet
     * rechtstreeks naar een globale ingebouwde functie. Relatieve
     * namespace-namen en ongeresolveerde unqualified names blijven
     * conservatief zichtbaar. Er is geen alias- of gegevensstroomresolver.
     */
    private static function projectCallName(
        ?int $id,
        string $text,
        ?int $previousSignificantId,
        bool $functionNameExpected,
        bool $attributeNameExpected
    ): ?string {
        if ($id === null || in_array($id, [
            T_WHITESPACE, T_COMMENT, T_DOC_COMMENT, T_INLINE_HTML,
            T_CONSTANT_ENCAPSED_STRING, T_ENCAPSED_AND_WHITESPACE,
            T_START_HEREDOC, T_END_HEREDOC, T_VARIABLE,
        ], true)) {
            return null;
        }

        $nonFunctionContext = $functionNameExpected
            || $attributeNameExpected
            || in_array($previousSignificantId, [
                T_OBJECT_OPERATOR, T_NULLSAFE_OBJECT_OPERATOR,
                T_DOUBLE_COLON, T_NEW,
            ], true);

        if ($nonFunctionContext && (in_array($id, [
            T_STRING, T_NAME_QUALIFIED, T_NAME_FULLY_QUALIFIED, T_NAME_RELATIVE,
        ], true) || self::isIdentifierText($text))) {
            return self::mask($text);
        }

        if ($id === T_NAME_QUALIFIED) {
            // Vendor\function() is een expliciete namespacedfunctie.
            return self::mask($text);
        }

        if ($id === T_NAME_FULLY_QUALIFIED) {
            $name = substr($text, 1);
            if (str_contains($name, '\\')) {
                return self::mask($text);
            }

            // \system() is juist een globale functieaanroep. Vervang
            // alleen de namespace-separator door één spatie, zodat ook
            // de bestaande geneste combinatieregels correct blijven werken.
            return ' ' . $name;
        }

        return null;
    }

    private static function isIdentifierText(string $text): bool
    {
        // Reserved words kunnen ook als methode-/attribuutnaam voorkomen.
        // Deze controle wordt alleen in een bekende niet-functiecontext gebruikt.
        $result = preg_match('/^[A-Za-z_\x80-\xff][A-Za-z0-9_\x80-\xff]*$/D', $text);
        if ($result === false) {
            throw new \RuntimeException('HKL: naamcontextcontrole niet volledig uitgevoerd.');
        }
        return $result === 1;
    }

    private static function mask(string $text): string
    {
        // strtr met twee byte-tabellen maskeert ook binaire/UTF-8-bronbytes
        // in één bewerking, zonder de byteposities of CR/LF te veranderen.
        static $from = null;
        static $to = null;
        if ($from === null) {
            $from = '';
            for ($byte = 0; $byte <= 255; ++$byte) {
                if ($byte !== 10 && $byte !== 13) {
                    $from .= chr($byte);
                }
            }
            $to = str_repeat(' ', strlen($from));
        }

        return strtr($text, $from, $to);
    }
}
