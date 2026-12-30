<?php

declare(strict_types=1);

namespace HKL\Forensics\Core\Detection;

use RuntimeException;

/**
 * A bounded local correlation check for an existing upload+extension signal.
 * Not a full PHP dataflow or authorization analysis. Unclear syntax keeps
 * the old high priority; lack of correlation is still a review finding.
 */
final class PhpUploadEvidence
{
    private const EXTENSION = '/\.(?:php[0-9]*|phtml|pht|phtm|phar)[\'"]/i';
    private const USER_INPUT = '/\$_(?:GET|POST|REQUEST|COOKIE|FILES)\b/i';

    public static function hasCorrelatedDestination(array $views): bool
    {
        $code = $views['analysis_code'];
        $text = $views['without_comments'];
        $offset = 0;
        $calls = 0;
        $passes = 0;
        while ($offset < strlen($code)) {
            $matched = preg_match('/(?<![A-Za-z0-9_$\x80-\xff])move_uploaded_file\s*\(/i',
                $code, $match, PREG_OFFSET_CAPTURE, $offset);
            self::requireMatchStatus($matched);
            if ($matched === 0) {
                return false;
            }
            [$call, $start] = $match[0];
            if (++$calls > 32) {
                return true;
            }
            $open = $start + strlen($call) - 1;
            $args = self::argumentSpans($code, $open);
            if ($args === null || count($args) !== 2) {
                return true;
            }
            [$from, $to] = $args;
            // PHP supports named arguments in either order. If either is
            // named, prefer the explicit destination; unknown form stays high.
            $fromCode = substr($code, $from[0], $from[1]);
            $toCode = substr($code, $to[0], $to[1]);
            if (self::matches('/\A\s*to\s*:/i', $fromCode)) {
                $to = $from;
                $toCode = $fromCode;
            } elseif (self::matches('/\A\s*from\s*:/i', $toCode)) {
                return true;
            }
            $toText = substr($text, $to[0], $to[1]);
            if (self::matches(self::EXTENSION, $toText) || self::matches(self::USER_INPUT, $toCode)) {
                return true;
            }

            // Recognize a simple assignment to a destination variable, e.g.
            // an executable literal or direct request input. No attempt to
            // infer safety from a variable or a filter elsewhere in the file.
            $variables = preg_match_all('/\$[A-Za-z_][A-Za-z0-9_]*/', $toCode, $names);
            self::requireMatchStatus($variables);
            $names = array_values(array_unique($names[0] ?? []));
            if (count($names) > 12) {
                return true;
            }
            foreach ($names as $name) {
                $assignment = '/(?<![A-Za-z0-9_$\x80-\xff])' . preg_quote($name, '/')
                    . '\s*=\s*(?!=|>)/';
                $at = 0;
                $assignments = 0;
                while ($at < strlen($code)) {
                    if (++$passes > 64) {
                        return true;
                    }
                    $found = preg_match($assignment, $code, $assign, PREG_OFFSET_CAPTURE, $at);
                    self::requireMatchStatus($found);
                    if ($found === 0) {
                        break;
                    }
                    if (++$assignments > 32) {
                        return true;
                    }
                    $expr = $assign[0][1] + strlen($assign[0][0]);
                    $end = strpos($code, ';', $expr);
                    if ($end === false || $end - $expr > 4096) {
                        return true;
                    }
                    if (self::matches(self::EXTENSION, substr($text, $expr, $end - $expr))
                        || self::matches(self::USER_INPUT, substr($code, $expr, $end - $expr))) {
                        return true;
                    }
                    $at = $expr;
                }
            }
            $offset = $open + 1;
        }
        return false;
    }

    /** @return list<array{int,int}>|null */
    private static function argumentSpans(string $code, int $open): ?array
    {
        $end = min(strlen($code), $open + 4097);
        $stack = ['('];
        $start = $open + 1;
        $spans = [];
        for ($i = $start; $i < $end; ++$i) {
            $char = $code[$i];
            if (str_contains('([{', $char)) {
                $stack[] = $char;
            } elseif (str_contains(')]}', $char)) {
                $top = array_pop($stack);
                if ($top === null || strpos('([{', $top) !== strpos(')]}', $char)) {
                    return null;
                }
                if ($stack === []) {
                    $spans[] = [$start, $i - $start];
                    return $spans;
                }
            } elseif ($char === ',' && count($stack) === 1) {
                $spans[] = [$start, $i - $start];
                if (count($spans) > 2) {
                    return null;
                }
                $start = $i + 1;
            }
        }
        return null;
    }

    private static function matches(string $pattern, string $text): bool
    {
        $result = preg_match($pattern, $text);
        self::requireMatchStatus($result);
        return $result === 1;
    }

    private static function requireMatchStatus(int|false $result): void
    {
        if ($result === false) {
            throw new RuntimeException('Uploadcorrelatie niet volledig uitgevoerd.');
        }
    }
}
