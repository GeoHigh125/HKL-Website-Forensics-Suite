<?php

declare(strict_types=1);

use HKL\Forensics\Core\Distribution\TNGDistributionPolicy;
use HKL\Forensics\Http\Controllers\TNGDashboardController;

require dirname(__DIR__) . '/vendor/autoload.php';
if (!TNGDashboardController::isLocal($_SERVER)) {
    http_response_code(403);
    exit('Dit dashboard is uitsluitend bedoeld voor localhost.');
}
$config = require dirname(__DIR__) . '/config/app.php';
header('Content-Type: text/html; charset=UTF-8');
header('Cache-Control: no-store');
header('X-Content-Type-Options: nosniff');
header("Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'");
?>
<!doctype html>
<html lang="nl">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>TNG | HKL Website Forensics Suite</title>
    <link rel="stylesheet" href="/assets/css/dashboard.css?v=0003e-4e">
    <script defer src="/assets/js/dashboard-ui.js?v=0003d-6b"></script>
    <script defer src="/assets/js/binary-review-panel.js?v=0003e-4e.1"></script>
    <script defer src="/assets/js/tng-dashboard.js?v=0003e-4e"></script>
</head>
<body>
<?php
$dashboardPlatform = 'TNG';
require dirname(__DIR__) . '/resources/views/dashboard_header.php';
?>
<main>
    <section class="card">
        <h2>TNG-scan</h2>
        <p>Scan een stabiele, lokale kopie van je TNG-installatie. Gebruik geen actieve website als scanbron.</p>
        <form id="tng-start-form">
            <label for="scan_path">Scanpad</label>
            <input id="scan_path" type="text" required maxlength="4096" autocomplete="off" placeholder="D:\Back-up\genealogie">
            <?php if (!TNGDistributionPolicy::STANDARD_ONLY): ?>
            <fieldset>
                <legend>Scaninstellingen</legend>
                <label for="map_profile">Mapprofiel</label>
                <select id="map_profile">
                    <option value="standard">Standaard TNG</option>
                    <option value="HKL">HKL (eigen mappen)</option>
                </select>
                <label class="check"><input id="include_hkl_iocs" type="checkbox"> Historische HKL-incidentindicatoren meenemen</label>
                <p class="muted">Het HKL-mapprofiel en de incidentindicatoren zijn onafhankelijke instellingen.</p>
            </fieldset>
            <?php else: ?>
                <input id="map_profile" type="hidden" value="standard">
                <input id="include_hkl_iocs" type="checkbox" hidden>
                <p class="muted">Mapprofiel: Standaard TNG.</p>
            <?php endif; ?>
            <div class="form-actions"><button type="submit" id="start-button">Start scan</button></div>
        </form>
        <details id="resume-panel">
            <summary>Bestaande scan openen of hervatten</summary>
            <form id="tng-resume-form" class="resume-form">
                <label for="resume_id">Scan-ID</label>
                <input id="resume_id" type="text" required maxlength="62" placeholder="HKL-TNG-YYYYMMDD-HHMMSS-xxxxxxxxxx" autocomplete="off">
                <button type="submit" id="resume-button">Open / hervat scan</button>
            </form>
            <p class="muted">Ook scan-ID's van de TNG CLI worden ondersteund. Een afgeronde scan opent het rapport.</p>
        </details>
        <p id="operation-status" role="status" aria-live="polite">Gereed.</p>
        <p id="operation-error" class="error" role="alert" hidden></p>
        <button id="pause-button" type="button" class="secondary" hidden>Pauzeer na huidige batch</button>
    </section>

    <section class="card" id="inventory-section" hidden>
        <h2>Inventarisatie</h2>
        <p>Scan-ID: <code id="scan-id"></code></p>
        <dl class="facts">
            <div><dt>Platform</dt><dd>TNG</dd></div>
            <div><dt>Versie</dt><dd id="version">—</dd></div>
            <div><dt>Mapprofiel</dt><dd id="profile">—</dd></div>
            <div><dt>Historische indicatoren</dt><dd id="iocs">—</dd></div>
            <div><dt>Bestanden</dt><dd id="inventory-count">—</dd></div>
            <div><dt>Niet leesbaar / overgeslagen</dt><dd id="inventory-gaps">—</dd></div>
        </dl>
        <p class="status-line" id="inventory-status">Inventarisatie wordt opgebouwd.</p>
        <progress id="inventory-progress" aria-label="Voortgang inventarisatie" max="100"></progress>
        <p class="muted">Padinventarisatie zonder volledige bronbestand-hashes.</p>
        <details class="performance-details">
            <summary>Prestatiemeting inventarisatie</summary>
            <table><tbody><tr><th scope="row">Checkpointduur padinventaris</th><td id="tng-inventory-checkpoint-time">Niet gemeten</td></tr></tbody></table>
            <p class="muted">TNG rapporteert geen afzonderlijke MIME- of SHA-256-tijden voor de padinventaris.</p>
        </details>
    </section>

    <section class="card" id="risk-section" hidden>
        <h2>Risicoanalyse</h2>
        <p class="status-line" id="risk-status">Niet gestart.</p>
        <div class="progress-line"><span>Bestanden: <strong id="risk-files">0 / 0</strong></span><strong id="risk-percent">0%</strong></div>
        <progress id="risk-progress" aria-label="Voortgang risicoanalyse" max="100" value="0"></progress>
        <p>Huidig bestand: <code id="risk-current">—</code></p>
        <p>Actieve tijd: <strong id="risk-elapsed">00:00</strong> · Schatting resterend: <strong id="risk-remaining">—</strong></p>
        <h3>Risicotelling</h3>
        <div class="risk-grid">
            <div class="severity-critical">Kritiek<strong id="count-critical">0</strong></div>
            <div class="severity-high">Hoog<strong id="count-high">0</strong></div>
            <div class="severity-medium">Middel<strong id="count-medium">0</strong></div>
            <div class="severity-low">Laag<strong id="count-low">0</strong></div>
            <div>Totaal<strong id="count-total">0</strong></div>
        </div>
        <h3>Analysedekking</h3>
        <p id="coverage-status" class="notice">Analyse nog niet afgerond.</p>
        <dl class="facts">
            <div><dt>PHP-kandidaten afgerond</dt><dd id="php-complete">0 / 0</dd></div>
            <div><dt>PHP onvolledig</dt><dd id="php-incomplete">0</dd></div>
            <div><dt>Onvolledige records</dt><dd id="incomplete-records">0</dd></div>
            <div><dt>Mislukte records</dt><dd id="failed-records">0</dd></div>
            <div><dt>Steekproefsgewijze probes</dt><dd id="probe-sampled">0</dd></div>
            <div><dt>Overgeslagen inventarisitems</dt><dd id="skipped-records">0</dd></div>
        </dl>
        <p class="muted">Statische PHP-analyse en begrensde bestandscontrole; geen volledige archief-, database-, shell- of serveranalyse. De padinventaris bevat geen bronbestand-hashes. Indicatoren zijn geen bewijs van malware; 100% voortgang is geen schoonverklaring.</p>
        <details class="performance-details">
            <summary>Prestatiemeting risicoanalyse</summary>
            <table><tbody>
                <tr><th scope="row">Actieve batchverwerking</th><td id="tng-risk-active-time">Niet gemeten</td></tr>
                <tr><th scope="row">Checkpointduur risicoanalyse</th><td id="tng-risk-checkpoint-time">Niet gemeten</td></tr>
            </tbody></table>
            <p class="muted">Checkpointduur kan ook pauzes en wachttijd bevatten. Actieve tijd meet alleen de serverbatches.</p>
        </details>
    </section>

    <section class="card" id="binary-review-section" hidden></section>

    <?php
    $dashboardReportServerSide = true;
    require dirname(__DIR__) . '/resources/views/dashboard_findings.php';
    ?>
</main>
</body>
</html>
