<?php

declare(strict_types=1);

/** Synthetic structural fixtures, never execute or render them. */
final class BinaryContainerFixtures
{
    public static function chunk(string $type, string $data): string
    {
        return pack('N', strlen($data)) . $type . $data . hash('crc32b', $type . $data, true);
    }

    public static function png(string $data, string $metadata = '', string $trailer = ''): string
    {
        return "\x89PNG\r\n\x1a\n"
            . self::chunk('IHDR', pack('NNCCCCC', 1, 1, 8, 2, 0, 0, 0))
            . ($metadata !== '' ? self::chunk('tEXt', $metadata) : '')
            . self::chunk('IDAT', $data) . self::chunk('IEND', '') . $trailer;
    }

    private static function segment(int $marker, string $data): string
    {
        return "\xff" . chr($marker) . pack('n', strlen($data) + 2) . $data;
    }

    public static function jpeg(string $data, string $metadata = '', string $trailer = ''): string
    {
        return "\xff\xd8"
            . ($metadata !== '' ? self::segment(0xfe, $metadata) : '')
            . self::segment(0xc0, "\x08\x00\x01\x00\x01\x01\x01\x11\x00")
            . self::segment(0xda, "\x01\x01\x00\x00\x3f\x00")
            . $data . "\xff\xd9" . $trailer;
    }

    public static function pdf(string $data, bool $filtered = true, bool $indirect = false,
        string $outside = '', string $trailer = ''): string
    {
        $length = $indirect ? '2 0 R' : (string) strlen($data);
        $prefix = "%PDF-1.4\n1 0 obj\n<< /Length " . $length
            . ($filtered ? ' /Filter /FlateDecode' : '') . " >>\nstream\n";
        $body = $prefix . $data . "\nendstream\nendobj\n" . $outside;
        $xref = strlen($body);
        return $body . "xref\n0 2\n0000000000 65535 f \n0000000009 00000 n \n"
            . "trailer\n<< /Size 2 >>\nstartxref\n" . $xref . "\n%%EOF\n" . $trailer;
    }
}
