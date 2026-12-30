<?php

declare(strict_types=1);

use HKL\Forensics\Http\Controllers\TNGDashboardController;

require_once dirname(__DIR__) . '/bin/standalone-bootstrap.php';

ini_set('display_errors', '0');
header('Content-Type: application/json; charset=UTF-8');
header('Cache-Control: no-store');
header('X-Content-Type-Options: nosniff');

try {
    if (!TNGDashboardController::isLocalJsonPost($_SERVER)) {
        http_response_code(403);
        echo '{"success":false,"message":"Alleen lokale JSON-aanvragen vanuit het dashboard zijn toegestaan."}';
        exit;
    }
    $raw = file_get_contents('php://input', false, null, 0, 16385);
    if (!is_string($raw) || strlen($raw) > 16384) {
        throw new InvalidArgumentException('Aanvraag ontbreekt of is te groot.');
    }
    $request = json_decode($raw, true, 16, JSON_THROW_ON_ERROR);
    $action = $_GET['action'] ?? null;
    if (!is_array($request) || array_is_list($request) || !is_string($action)) {
        throw new InvalidArgumentException('Ongeldige API-aanvraag.');
    }
    if ($action === 'start' && array_diff(array_keys($request), ['scan_id', 'scan_path']) !== []) {
        throw new InvalidArgumentException('Alleen het standaard-TNG-profiel is beschikbaar.');
    }
    $controller = new TNGDashboardController(dirname(__DIR__) . '/storage');
    $response = $controller->dispatch($action, $request);
    echo json_encode($response, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES
        | JSON_INVALID_UTF8_SUBSTITUTE | JSON_THROW_ON_ERROR);
} catch (InvalidArgumentException | JsonException $exception) {
    http_response_code(400);
    echo json_encode(['success' => false, 'message' => 'Ongeldige aanvraag: ' . $exception->getMessage()],
        JSON_INVALID_UTF8_SUBSTITUTE);
} catch (RuntimeException $exception) {
    http_response_code(409);
    echo json_encode(['success' => false, 'message' => $exception->getMessage()], JSON_INVALID_UTF8_SUBSTITUTE);
} catch (Throwable $exception) {
    http_response_code(500);
    // No target content, stack trace or arbitrary exception details in the browser.
    echo '{"success":false,"message":"Interne scanfout. Controleer de lokale PHP-terminal."}';
}
