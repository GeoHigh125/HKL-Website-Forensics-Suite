<?php

declare(strict_types=1);

use HKL\Forensics\Core\Distribution\TNGDistributionPolicy;
use HKL\Forensics\Http\Controllers\TNGDashboardController;

ini_set('display_errors', '0');
header('Cache-Control: no-store');
header('X-Content-Type-Options: nosniff');
header('Referrer-Policy: no-referrer');

function standaloneReject(int $code): never
{
    http_response_code($code);
    header('Content-Type: text/plain; charset=UTF-8');
    exit($code === 403 ? 'Local PHP development server only.' : 'Standard TNG edition unavailable.');
}

if (PHP_SAPI !== 'cli-server') {
    standaloneReject(403);
}
try {
    require_once dirname(__DIR__) . '/vendor/autoload.php';
    if (!TNGDashboardController::isLocal($_SERVER)) {
        standaloneReject(403);
    }
    if (!TNGDistributionPolicy::STANDARD_ONLY) {
        standaloneReject(503);
    }
} catch (Throwable $e) {
    standaloneReject(503);
}
