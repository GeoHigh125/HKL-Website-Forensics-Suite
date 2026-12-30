<?php

declare(strict_types=1);

require_once __DIR__ . '/standalone-bootstrap.php';

// Serve only the explicit public routes and static assets included in this edition.
$path = explode('?', $_SERVER['REQUEST_URI'] ?? '', 2)[0];
$method = $_SERVER['REQUEST_METHOD'] ?? '';
$public = dirname(__DIR__) . '/public';

if ($path === '/health' && $method === 'GET') {
    // Confirms that the launcher reached its own newly started local process.
    // Not an authentication mechanism; never use as a scan credential.
    $token = getenv('HKL_TNG_START_TOKEN');
    if (!is_string($token) || preg_match('/\A[a-f0-9]{32}\z/D', $token) !== 1) {
        http_response_code(404);
        exit;
    }
    header('Content-Type: text/plain; charset=UTF-8');
    echo $token;
    return true;
}
if (($path === '/' || $path === '/index.php') && $method === 'GET') {
    require $public . '/index.php';
    return true;
}
if ($path === '/tng-api.php' && $method === 'POST') {
    require $public . '/tng-api.php';
    return true;
}
$assets = [
    '/assets/css/dashboard.css' => 'text/css',
    '/assets/css/standalone.css' => 'text/css',
    '/assets/js/standalone-language.js' => 'text/javascript',
    '/assets/js/standalone-ui.js' => 'text/javascript',
    '/assets/js/standalone-dashboard.js' => 'text/javascript',
    '/assets/js/binary-review-panel.js' => 'text/javascript',
];
if (in_array($method, ['GET', 'HEAD'], true) && isset($assets[$path])) {
    $file = $public . $path;
    if (is_file($file) && !is_link($file)) {
        header('Content-Type: ' . $assets[$path] . '; charset=UTF-8');
        if ($method === 'GET') readfile($file);
        return true;
    }
}
http_response_code(404);
header('Content-Type: text/plain; charset=UTF-8');
echo 'Not found.';
return true;
