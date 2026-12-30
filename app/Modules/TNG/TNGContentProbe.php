<?php

declare(strict_types=1);

namespace HKL\Forensics\Modules\TNG;

use HKL\Forensics\Core\Detection\PhpBinaryMarker;

/**
 * Bounded static probe of files that do not already have a PHP-like name.
 * It recognizes textual PHP opening tags and script headers, not malware.
 * Larger files are sampled at the beginning and end, never decompressed.
 */
final class TNGContentProbe
{
    public const MAX_FULL_BYTES = 65536;
    public const SAMPLE_BYTES = 32768;

    /** @return array{status:string,bytes:int,php_marker:bool,marker_quality:string,image_signature:?string,binary_format:?string,shebang:bool,reason_code:?string} */
    public function inspect(string $absolutePath): array
    {
        if (!is_file($absolutePath) || !is_readable($absolutePath)) {
            return $this->incomplete('unreadable', 0);
        }
        $handle = @fopen($absolutePath, 'rb');
        if ($handle === false) {
            return $this->incomplete('read-failed', 0);
        }

        $bytes = 0;
        try {
            $stat = @fstat($handle);
            if (!is_array($stat) || !is_int($stat['size'] ?? null) || $stat['size'] < 0) {
                return $this->incomplete('unknown-size', 0);
            }
            $size = $stat['size'];
            $full = $size <= self::MAX_FULL_BYTES;
            $prefix = $this->readExactly($handle, $full ? $size : self::SAMPLE_BYTES);
            $bytes += strlen($prefix);
            if (strlen($prefix) !== ($full ? $size : self::SAMPLE_BYTES)) {
                return $this->incomplete('read-failed', $bytes);
            }
            $suffix = '';
            if (!$full) {
                if (@fseek($handle, $size - self::SAMPLE_BYTES, SEEK_SET) !== 0) {
                    return $this->incomplete('seek-failed', $bytes);
                }
                $suffix = $this->readExactly($handle, self::SAMPLE_BYTES);
                $bytes += strlen($suffix);
                if (strlen($suffix) !== self::SAMPLE_BYTES) {
                    return $this->incomplete('read-failed', $bytes);
                }
            }
            $after = @fstat($handle);
            if (!is_array($after) || ($after['size'] ?? null) !== $size) {
                return $this->incomplete('file-changed', $bytes);
            }

            // Do not concatenate separate samples: this could create a false marker.
            $imageSignature = PhpBinaryMarker::imageSignature($prefix);
            $binaryFormat = PhpBinaryMarker::formatSignature($prefix);
            try {
                $phpPrefix = PhpBinaryMarker::quality($prefix);
                $phpSuffix = PhpBinaryMarker::quality($suffix);
            } catch (\RuntimeException $exception) {
                return $this->incomplete('pattern-error', $bytes);
            }
            $quality = in_array('credible', [$phpPrefix, $phpSuffix], true) ? 'credible'
                : (in_array('ambiguous', [$phpPrefix, $phpSuffix], true) ? 'ambiguous' : 'none');
            $shebang = preg_match('/\A(?:\xEF\xBB\xBF)?#![^\r\n]{1,256}/', $prefix);
            if ($shebang === false) {
                return $this->incomplete('pattern-error', $bytes);
            }

            return [
                'status' => $full ? 'full' : 'sampled',
                'bytes' => $bytes,
                'php_marker' => $quality !== 'none',
                'marker_quality' => $quality,
                'image_signature' => $imageSignature,
                'binary_format' => $binaryFormat,
                'shebang' => $shebang === 1,
                'reason_code' => null,
            ];
        } finally {
            fclose($handle);
        }
    }

    /** @param resource $handle */
    private function readExactly($handle, int $length): string
    {
        $result = '';
        while (strlen($result) < $length) {
            $chunk = @fread($handle, $length - strlen($result));
            if (!is_string($chunk) || $chunk === '') {
                break;
            }
            $result .= $chunk;
        }
        return $result;
    }

    private function incomplete(string $reason, int $bytes): array
    {
        return [
            'status' => 'incomplete',
            'bytes' => $bytes,
            'php_marker' => false,
            'marker_quality' => 'unknown',
            'image_signature' => null,
            'binary_format' => null,
            'shebang' => false,
            'reason_code' => $reason,
        ];
    }
}
