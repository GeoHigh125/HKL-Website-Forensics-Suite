<?php

declare(strict_types=1);

use HKL\Forensics\Core\Distribution\TNGDistributionPolicy;

if (PHP_SAPI !== 'cli' || PHP_VERSION_ID < 80100) {
    fwrite(STDERR, "PHP 8.1+ CLI required.\n");
    exit(2);
}
try {
    $root = dirname(__DIR__);
    foreach (['tokenizer', 'json', 'pcre', 'hash'] as $extension) {
        if (!extension_loaded($extension)) {
            throw new RuntimeException('Required PHP extension missing: ' . $extension);
        }
    }
    foreach (['vendor/autoload.php', 'public/index.php', 'public/tng-api.php', 'public/assets/css/dashboard.css',
        'public/assets/css/standalone.css', 'public/assets/js/standalone-language.js', 'public/assets/js/standalone-ui.js',
        'public/assets/js/standalone-dashboard.js', 'public/assets/js/binary-review-panel.js',
        'bin/tng-binary-review.js', 'bin/tng-binary-verify.js', 'bin/tng-review-policy.js', 'bin/standalone-router.php', 'bin/standalone-bootstrap.php'] as $file) {
        if (!is_file($root . '/' . $file)) {
            throw new RuntimeException('Missing scanner file: ' . $file);
        }
    }
    require $root . '/vendor/autoload.php';
    if (!TNGDistributionPolicy::STANDARD_ONLY || is_dir($root . '/app/Internal')
        || class_exists('HKL\\Forensics\\Internal\\HklInternalProfile')) {
        throw new RuntimeException('Not an isolated standard TNG edition.');
    }
    if (!is_dir($root . '/storage') || !is_writable($root . '/storage')) {
        throw new RuntimeException('Scanner storage missing or not writable.');
    }
    echo "PHP ", PHP_VERSION, " | Standard TNG policy OK\n";
    if (!function_exists('proc_open')) {
        echo "Warning: separate PHP analysis worker unavailable; large-file coverage may be limited.\n";
    }
} catch (Throwable $e) {
    fwrite(STDERR, "Scanner preflight failed: " . $e->getMessage() . PHP_EOL);
    exit(2);
}
