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
}
