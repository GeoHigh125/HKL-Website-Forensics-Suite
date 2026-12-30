<?php

declare(strict_types=1);

namespace HKL\Forensics\Core\Detection;

use RuntimeException;

/**
 * Recognize image signatures and grade opening-tag evidence, not file safety.
 * A signature is not proof of a valid image; a hybrid file remains suspect.
 * No decoding, rendering, decompression or execution of the source is done.
 */
final class PhpBinaryMarker
{
    public static function imageSignature(string $prefix): ?string
    {
        return match (true) {
            str_starts_with($prefix, "\x89PNG\r\n\x1a\n") => 'png',
            str_starts_with($prefix, "\xff\xd8\xff") => 'jpeg',
            str_starts_with($prefix, 'GIF87a'), str_starts_with($prefix, 'GIF89a') => 'gif',
            str_starts_with($prefix, 'RIFF') && substr($prefix, 8, 4) === 'WEBP' => 'webp',
            str_starts_with($prefix, "II\x2a\x00"), str_starts_with($prefix, "MM\x00\x2a") => 'tiff',
            str_starts_with($prefix, "\x00\x00\x01\x00") => 'ico',
            default => null,
        };
    }

    /**
     * none: no recognized tag; ambiguous: only weak short/echo byte patterns;
     * credible: explicit full tag or a short tag with plausible textual code.
     * Ambiguous is never a clean verdict. If the bounded examination cannot
     * decide, preserve the higher priority. Full tags always remain credible.
     */
    public static function quality(string $source): string
    {
        $offset = 0;
        $seen = 0;
        $length = strlen($source);
        while ($offset < $length) {
            $found = preg_match(
                '/<\?(?:php(?=\s|\z)|=|\s*(?=\$|(?:echo|print|if|function|eval|include|include_once|require|require_once|exit|die|namespace|class)\b|[A-Za-z_][A-Za-z0-9_]*\s*\(|[`@]|\/\*|\/\/|#))/i',
                $source, $match, PREG_OFFSET_CAPTURE, $offset
            );
            if ($found === false) {
                throw new RuntimeException('PHP-markercontrole niet volledig uitgevoerd.');
            }
            if ($found === 0) {
                break;
            }
            [$tag, $position] = $match[0];
            if (++$seen > 256 || strcasecmp($tag, '<?php') === 0) {
                return 'credible';
            }
            $after = $position + strlen($tag);
            $window = substr($source, $after, 160);
            // Look at a contiguous printable sequence, never at arbitrary
            // bytes joined across a binary gap or two probe samples.
            $run = strspn($window, "\t\r\n !\"#$%&'()*+,-./0123456789:;<=>?@ABCDEFGHIJKLMNOPQRSTUVWXYZ[\\]^_`abcdefghijklmnopqrstuvwxyz{|}~");
            $text = trim(substr($window, 0, $run));
            // This is a conservative plausibility test, not a PHP parser.
            // Long text, a closing tag, or short code-shaped punctuation
            // keeps the original priority, even for apparently harmless PHP.
            if (strlen($text) >= 12 || str_contains($text, '?>')
                || (strlen($text) >= 2 && strpbrk($text, ';(={') !== false)) {
                return 'credible';
            }
            $offset = $position + max(2, strlen($tag));
        }
        return $seen > 0 ? 'ambiguous' : 'none';
    }

    /**
     * Format hint only. The existing image signature stays separate from PDF.
     */
    public static function formatSignature(string $prefix): ?string
    {
        return self::imageSignature($prefix)
            ?? (str_starts_with($prefix, '%PDF-') ? 'pdf' : null);
    }

    /**
     * Apply only to the whole, bounded source of a marker-based candidate.
     * "bounded-structure" means limited container boundary checks, not a
     * valid/decompressed image or a validated PDF. A CRC is not authenticity.
     * Never treat an extension, header, or incomplete parse as proof of safety.
     *
     * @return array{format:?string,structure:string,quality:string,offset:?int,region:?string}
     */
    public static function structuredEvidence(string $source): array
    {
        $format = self::formatSignature(substr($source, 0, 16));
        $result = ['format' => $format, 'structure' => 'unconfirmed',
            'quality' => 'unknown', 'offset' => null, 'region' => null];
        if (strlen($source) > PhpAnalysisLimits::MAX_SOURCE_BYTES) {
            return $result;
        }
        $result['quality'] = self::quality($source);
        if ($format === null) {
            return $result;
        }
        $layout = match ($format) {
            'png' => self::pngLayout($source),
            'jpeg' => self::jpegLayout($source),
            'pdf' => self::pdfLayout($source),
            default => null,
        };
        // Unsupported/truncated/uncertain structures are never newly lowered.
        if ($layout === null) {
            if ($result['quality'] !== 'none') {
                $result['quality'] = 'credible';
            }
            return $result;
        }
        $result['structure'] = $layout['end'] === strlen($source)
            ? 'bounded-structure' : 'trailing-data';

        $offset = 0;
        $count = 0;
        $examined = 0;
        $rangeIndex = 0;
        $allWeak = $result['structure'] === 'bounded-structure';
        $firstRegion = null;
        $decisiveOffset = null;
        while (($position = strpos($source, '<?', $offset)) !== false) {
            $offset = $position + 2;
            if (++$examined > 256) {
                $result['quality'] = 'credible';
                $result['region'] = 'marker-budget';
                $result['offset'] = $position;
                return $result;
            }
            if (preg_match('/\A<\?xml(?=[\s?])/i', substr($source, $position, 12)) === 1) {
                continue;
            }
            ++$count;
            $result['offset'] ??= $position;
            while (isset($layout['ranges'][$rangeIndex])
                && $layout['ranges'][$rangeIndex][1] <= $position) {
                ++$rangeIndex;
            }
            $range = $layout['ranges'][$rangeIndex] ?? null;
            $inside = $range !== null && $range[0] <= $position
                && $position + 2 <= $range[1];
            $region = $inside ? $range[2] : ($position >= $layout['end'] ? 'trailing-data' : 'other-data');
            $firstRegion ??= $region;
            if (!$inside || !self::weakShortMarker($source, $position, $range[1])) {
                $allWeak = false;
                if ($decisiveOffset === null) {
                    $decisiveOffset = $position;
                    $result['region'] = $region;
                }
            }
        }
        if ($count === 0) {
            return $result;
        }
        $result['region'] ??= $firstRegion;
        $result['offset'] = $decisiveOffset ?? $result['offset'];
        // An earlier sample can appear credible due to random printable
        // punctuation. Only full evidence can reclassify it. Conversely any
        // explicit full tag, textual code, or marker outside a compressed
        // region keeps high-priority evidence.
        $result['quality'] = $allWeak ? 'ambiguous' : 'credible';
        return $result;
    }

    /**
     * Recognize only interrupted, weak short-tag byte sequences. Deliberately
     * preserve plausible code, including variables, calls, operators, textual
     * echo expressions, closing tags and textual backtick commands.
     */
    private static function weakShortMarker(string $source, int $position, int $end): bool
    {
        $tag = substr($source, $position, 5);
        if (strncasecmp($tag, '<?php', 5) === 0) {
            return false;
        }
        $echo = substr($source, $position, 3) === '<?=';
        $after = $position + ($echo ? 3 : 2);
        // Keep the entire check within one confirmed raw compressed region.
        if ($after >= $end) {
            return false;
        }
        $window = substr($source, $after, min(97, $end - $after));
        $run = strspn($window, "\t\r\n !\"#$%&'()*+,-./0123456789:;<=>?@ABCDEFGHIJKLMNOPQRSTUVWXYZ[\\]^_`abcdefghijklmnopqrstuvwxyz{|}~");
        if ($run === strlen($window) || $run > 48) {
            return false; // no observed binary interruption
        }
        $text = ltrim(substr($window, 0, $run));
        if (str_contains($text, '?>') || strpbrk($text, ";={}[]'\"") !== false
            || substr_count($text, '`') >= 2
            || preg_match('/\$[A-Za-z_][A-Za-z0-9_]*|[A-Za-z_][A-Za-z0-9_]*\s*\(|\b(?:echo|print|if|function|eval|include|include_once|require|require_once|exit|die|namespace|class|return|new)\b/i', $text) !== 0
            || str_starts_with($text, '//') || str_starts_with($text, '/*') || str_starts_with($text, '#')) {
            return false;
        }
        if ($echo && $text !== '' && preg_match('/\A[A-Za-z0-9_$+\-.(\x60@!]/', $text) !== 0) {
            return false; // plausible expression, not just punctuation
        }
        // PHP identifiers can contain high bytes. Preserve an immediate,
        // lexically connected variable operation or callable shape even if
        // its identifier is not ASCII. Do not join across control bytes.
        if (preg_match('~\A[ \t\r\n]*(?:\$[A-Za-z_\x80-\xff][A-Za-z0-9_\x80-\xff]*[ \t\r\n]*(?:[=;(\[]|->|::|\?>)|[A-Za-z_\x80-\xff][A-Za-z0-9_\x80-\xff]*[ \t\r\n]*\()~', $window) !== 0) {
            return false;
        }
        // A disconnected bare variable or partial generic call in compressed
        // bytes is not by itself evidence that this opening tag starts code.
        // Look only at individual printable runs, retaining complete call
        // shapes, variable operations, dangerous names, keywords and commands.
        if (self::laterCodeEvidence(substr($window, $run))) {
            return false;
        }
        // Contextual evidence, never proof of absence of PHP. The full source
        // is still processed by the ordinary token and strong textual rules.
        return true;
    }

    /**
     * The input is the remainder of one bounded region/window and begins
     * with the observed binary interruption. Never concatenate its runs.
     * PCRE failure remains conservative. Does not execute or parse PHP.
     */
    private static function laterCodeEvidence(string $remainder): bool
    {
        $matched = preg_match_all('/[\x09\x0a\x0d\x20-\x7e]+/', $remainder, $runs);
        if ($matched === false) {
            return true;
        }

        foreach ($runs[0] as $run) {
            // Known constructs and sensitive inputs remain review-worthy even
            // when only the beginning of their textual expression is visible.
            if (preg_match('~\b(?:echo|print|if|function|eval|include|include_once|require|require_once|exit|die|namespace|class|return|new)\b|\$_(?:GET|POST|REQUEST|COOKIE|FILES|SERVER|ENV|SESSION)\b|\b(?:assert|exec|shell_exec|system|passthru|proc_open|popen|pcntl_exec|call_user_func|call_user_func_array|base64_decode|gzinflate|gzuncompress|file_put_contents|move_uploaded_file|chmod|unlink|curl_exec)\s*\(|`[ \t]*[A-Za-z0-9_./-]~i', $run) !== 0) {
                return true;
            }
            // A normal unrelated identifier with only an opening parenthesis,
            // or a lone variable, is not enough here. Preserve complete call
            // shapes and variables with a connected operation instead.
            if (preg_match('~[A-Za-z_][A-Za-z0-9_]*[ \t]*\([^()\r\n]{0,64}\)|\$[A-Za-z_][A-Za-z0-9_]*[ \t\r\n]*(?:[=;.(\[]|->|::|\?>)|`[ -\x7e]{1,64}`~', $run) !== 0) {
                return true;
            }
        }
        return false;
    }

    /** @return ?array{end:int,ranges:list<array{int,int,string}>} */
    private static function pngLayout(string $source): ?array
    {
        $size = strlen($source);
        $p = 8;
        $ranges = [];
        $seenIdat = false;
        $idatClosed = false;
        for ($count = 0; $count < 4096 && $p + 12 <= $size; ++$count) {
            $length = unpack('N', substr($source, $p, 4))[1];
            $type = substr($source, $p + 4, 4);
            if ($length > $size - $p - 12 || preg_match('/\A[A-Za-z]{4}\z/D', $type) !== 1) {
                return null;
            }
            $start = $p + 8;
            $end = $start + $length;
            if (!hash_equals(hash('crc32b', substr($source, $p + 4, 4 + $length), true),
                substr($source, $end, 4))) {
                return null;
            }
            if ($count === 0) {
                if ($type !== 'IHDR' || $length !== 13) {
                    return null;
                }
                $header = unpack('Nwidth/Nheight/Cdepth/Ccolor/Ccompression/Cfilter/Cinterlace',
                    substr($source, $start, 13));
                if (!$header['width'] || !$header['height'] || $header['compression'] !== 0
                    || $header['filter'] !== 0 || !in_array($header['interlace'], [0, 1], true)
                    || !in_array($header['depth'], match ($header['color']) {
                        0 => [1, 2, 4, 8, 16], 2, 4, 6 => [8, 16], 3 => [1, 2, 4, 8],
                        default => [],
                    }, true)) {
                    return null;
                }
            } elseif ($type === 'IHDR') {
                return null;
            }
            if ($type === 'IDAT') {
                if ($idatClosed) {
                    return null;
                }
                $seenIdat = true;
                if ($length > 0) {
                    $ranges[] = [$start, $end, 'png-idat'];
                }
            } elseif ($seenIdat) {
                $idatClosed = true;
            }
            $p = $end + 4;
            if ($type === 'IEND') {
                return $seenIdat && $ranges !== [] && $length === 0
                    ? ['end' => $p, 'ranges' => $ranges] : null;
            }
        }
        return null;
    }

    /** Only JPEG scan data is considered compressed; never APP/COM metadata. */
    private static function jpegLayout(string $source): ?array
    {
        $size = strlen($source);
        $p = 2;
        $hasFrame = false;
        $ranges = [];
        $escapes = 0;
        for ($segments = 0; $segments < 4096 && $p < $size; ++$segments) {
            if ($source[$p] !== "\xff") {
                return null;
            }
            do { ++$p; } while ($p < $size && $source[$p] === "\xff");
            if ($p >= $size) {
                return null;
            }
            $marker = ord($source[$p++]);
            if ($marker === 0xd9) {
                return $hasFrame && $ranges !== [] ? ['end' => $p, 'ranges' => $ranges] : null;
            }
            // Standalone/restart markers are not accepted outside scan data.
            if ($marker === 0x00 || $marker === 0xd8 || $marker === 0x01
                || ($marker >= 0xd0 && $marker <= 0xd7) || $p + 2 > $size) {
                return null;
            }
            $length = unpack('n', substr($source, $p, 2))[1];
            if ($length < 2 || $length > $size - $p) {
                return null;
            }
            if (in_array($marker, [0xc0, 0xc1, 0xc2, 0xc3, 0xc5, 0xc6, 0xc7, 0xc9, 0xca, 0xcb, 0xcd, 0xce, 0xcf], true)) {
                if ($length < 11) {
                    return null;
                }
                $frame = unpack('Cprecision/nheight/nwidth/Ccomponents', substr($source, $p + 2, 6));
                if (!$frame['width'] || !$frame['height'] || !$frame['components']
                    || $length !== 8 + 3 * $frame['components']) {
                    return null;
                }
                $hasFrame = true;
            }
            if ($marker !== 0xda) {
                $p += $length;
                continue;
            }
            if (!$hasFrame || $length < 8 || $length !== 6 + 2 * ord($source[$p + 2])) {
                return null;
            }
            $p += $length;
            $start = $p;
            // FF00 byte stuffing, restart markers and marker fill bytes.
            while (($next = strpos($source, "\xff", $p)) !== false) {
                if (++$escapes > 262144) {
                    return null;
                }
                $q = $next + 1;
                while ($q < $size && $source[$q] === "\xff") {
                    ++$q;
                }
                if ($q >= $size) {
                    return null;
                }
                $code = ord($source[$q]);
                if ($code === 0 || ($code >= 0xd0 && $code <= 0xd7)) {
                    $p = $q + 1;
                    continue;
                }
                if ($next > $start) {
                    $ranges[] = [$start, $next, 'jpeg-scan'];
                }
                $p = $next;
                continue 2;
            }
            return null;
        }
        return null;
    }

    /**
     * PDF is deliberately partial: a final classic xref/EOF envelope and
     * simple direct-length filtered streams with exact endstream/endobj
     * boundaries. Indirect lengths, complex dictionaries, xref streams and
     * ambiguous boundaries get no confidence reduction. No decompression.
     */
    private static function pdfLayout(string $source): ?array
    {
        $size = strlen($source);
        if (preg_match('/\A%PDF-(?:1\.[0-7]|2\.0)(?:\r\n|\n|\r)/', substr($source, 0, 20)) !== 1
            || preg_match('/startxref[ \t\r\n]+([0-9]{1,8})[ \t\r\n]+%%EOF[ \t\r\n]*\z/D',
                substr($source, -128), $tail) !== 1) {
            return null;
        }
        $xref = (int) $tail[1];
        if ($xref >= $size || preg_match('/\Axref[ \t\r\n]/', substr($source, $xref, 8)) !== 1) {
            return null;
        }
        $ranges = [];
        $cursor = 0;
        for ($count = 0; $count < 4096; ++$count) {
            $found = preg_match('/[ \t\r\n]stream(?:\r\n|\n)/', $source, $m, PREG_OFFSET_CAPTURE, $cursor);
            if ($found !== 1) {
                return $found === 0 && $ranges !== [] ? ['end' => $size, 'ranges' => $ranges] : null;
            }
            [$delimiter, $position] = $m[0];
            $start = $position + strlen($delimiter);
            if ($position >= $xref) {
                return null;
            }
            $prefix = substr($source, max(0, $position - 3072), min(3072, $position));
            if (preg_match('/(?:\A|[\r\n])[0-9]{1,10}[ \t]+[0-9]{1,5}[ \t]+obj[ \t\r\n]*<<([^<>]{1,2048})>>[ \t\r\n]*\z/D',
                $prefix, $dict) !== 1) {
                return null;
            }
            $dictionary = $dict[1];
            if (strpbrk($dictionary, "%()") !== false || substr_count($dictionary, '/Length') !== 1
                || preg_match('~(?:\A|\s)/Length\s+([0-9]{1,8})(?=\s*(?:/|\z))~D', $dictionary, $length) !== 1) {
                return null;
            }
            $end = $start + (int) $length[1];
            if ($end > $xref || preg_match('/\A(?:\r\n|\r|\n)endstream[ \t\r\n]+endobj(?=[ \t\r\n]|\z)/',
                substr($source, $end, 64), $closing) !== 1) {
                return null;
            }
            if (substr_count($dictionary, '/Filter') === 1
                && preg_match('~(?:\A|\s)/Filter\s+/(?:FlateDecode|DCTDecode|JPXDecode|LZWDecode)(?=\s*(?:/|\z))~D', $dictionary) === 1
                && $end > $start) {
                $ranges[] = [$start, $end, 'pdf-filtered-stream'];
            }
            $cursor = $end + strlen($closing[0]);
        }
        return null;
    }
}
