<?php

declare(strict_types=1);

require_once dirname(__DIR__) . '/bin/standalone-bootstrap.php';

$lang = ($_GET['lang'] ?? null) === 'en' ? 'en' : 'nl';
function tr(string $nl, string $en): string
{
    global $lang;
    return htmlspecialchars($lang === 'en' ? $en : $nl, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}
header('Content-Type: text/html; charset=UTF-8');
header("Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; object-src 'none'");
?>
<!doctype html>
<html lang="<?= $lang ?>">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>HKL TNG Forensics Scanner</title>
    <link rel="stylesheet" href="/assets/css/dashboard.css">
    <link rel="stylesheet" href="/assets/css/standalone.css">
    <script defer src="/assets/js/standalone-language.js"></script>
    <script defer src="/assets/js/standalone-ui.js"></script>
    <script defer src="/assets/js/binary-review-panel.js"></script>
    <script defer src="/assets/js/standalone-dashboard.js"></script>
</head>
<body>
<header class="app-header">
    <div class="app-shell standalone-header">
        <div>
            <h1>HKL TNG Forensics Scanner</h1>
            <p><?= tr('Lokale, alleen-lezen bestandscontrole voor TNG', 'Local, read-only file inspection for TNG') ?></p>
        </div>
        <form id="language-form" method="get" action="/">
            <label for="language-select"><?= tr('Taal', 'Language') ?></label>
            <select id="language-select" name="lang">
                <option value="nl"<?= $lang === 'nl' ? ' selected' : '' ?>>Nederlands</option>
                <option value="en"<?= $lang === 'en' ? ' selected' : '' ?>>English</option>
            </select>
            <button type="submit" id="language-apply" class="secondary"><?= tr('Toepassen', 'Apply') ?></button>
        </form>
    </div>
</header>
<main>
    <noscript><p class="notice"><?= tr('Schakel JavaScript in voor de lokale scanbediening.', 'Enable JavaScript to use the local scan controls.') ?></p></noscript>
    <section class="card">
        <h2><?= tr('TNG-scan', 'TNG scan') ?></h2>
        <p><?= tr('Gebruik een stabiele, lokale kopie van je TNG-installatie, niet de actieve website. De scanner leest bestanden en schrijft rapporten alleen naar zijn eigen opslagmap.', 'Use a stable local copy of your TNG installation, not the live website. The scanner reads files and writes reports only to its own storage directory.') ?></p>
        <form id="tng-start-form">
            <label for="scan_path"><?= tr('Scanpad', 'Scan path') ?></label>
            <input id="scan_path" type="text" required maxlength="4096" autocomplete="off" placeholder="D:\Back-up\TNG">
            <p class="muted path-help"><?= tr('Plak het volledige pad naar de TNG-hoofdmap. Mapprofiel: standaard TNG.', 'Paste the full path to the TNG root directory. Folder profile: standard TNG.') ?></p>
            <div class="form-actions"><button type="submit" id="start-button"><?= tr('Start scan', 'Start scan') ?></button></div>
        </form>
        <details id="resume-panel">
            <summary><?= tr('Bestaande scan openen of hervatten', 'Open or resume an existing scan') ?></summary>
            <form id="tng-resume-form" class="resume-form">
                <label for="resume_id"><?= tr('Scan-ID', 'Scan ID') ?></label>
                <input id="resume_id" type="text" required maxlength="62" placeholder="HKL-TNG-YYYYMMDD-HHMMSS-xxxxxxxxxx" autocomplete="off">
                <button type="submit" id="resume-button"><?= tr('Open / hervat scan', 'Open / resume scan') ?></button>
            </form>
            <p class="muted"><?= tr('Gebruik een scan-ID uit deze standaardeditie. Een afgeronde scan opent het rapport. Pauzeer eerst voordat je de scanner afsluit.', 'Use a scan ID from this standard edition. A completed scan opens its report. Pause before closing the scanner.') ?></p>
        </details>
        <p id="operation-status" role="status" aria-live="polite"><?= tr('Gereed.', 'Ready.') ?></p>
        <p id="operation-error" class="error" role="alert" hidden></p>
        <button id="pause-button" type="button" class="secondary" hidden><?= tr('Pauzeer na huidige batch', 'Pause after current batch') ?></button>
    </section>
    <section class="card" id="inventory-section" hidden>
        <h2><?= tr('Inventarisatie', 'Inventory') ?></h2>
        <p><?= tr('Scan-ID:', 'Scan ID:') ?> <code id="scan-id"></code></p>
        <dl class="facts">
            <div><dt>Platform</dt><dd>TNG</dd></div>
            <div><dt><?= tr('Versie', 'Version') ?></dt><dd id="version">—</dd></div>
            <div><dt><?= tr('Mapprofiel', 'Folder profile') ?></dt><dd id="profile">—</dd></div>
            <div><dt><?= tr('Bestanden', 'Files') ?></dt><dd id="inventory-count">—</dd></div>
            <div><dt><?= tr('Niet leesbaar / overgeslagen', 'Unreadable / skipped') ?></dt><dd id="inventory-gaps">—</dd></div>
        </dl>
        <p class="status-line" id="inventory-status"><?= tr('Inventarisatie wordt opgebouwd.', 'Building inventory.') ?></p>
        <progress id="inventory-progress" aria-label="<?= tr('Voortgang inventarisatie', 'Inventory progress') ?>" max="100"></progress>
        <p class="muted"><?= tr('Padinventarisatie zonder volledige bronbestand-hashes.', 'Path inventory without full source file hashes.') ?></p>
        <details class="performance-details">
            <summary><?= tr('Prestatiemeting inventarisatie', 'Inventory timing') ?></summary>
            <table><tbody><tr><th scope="row"><?= tr('Checkpointduur padinventaris', 'Inventory checkpoint duration') ?></th><td id="tng-inventory-checkpoint-time"><?= tr('Niet gemeten', 'Not measured') ?></td></tr></tbody></table>
        </details>
    </section>
    <section class="card" id="risk-section" hidden>
        <h2><?= tr('Risicoanalyse', 'Risk analysis') ?></h2>
        <p class="status-line" id="risk-status"><?= tr('Niet gestart.', 'Not started.') ?></p>
        <div class="progress-line"><span><?= tr('Bestanden:', 'Files:') ?> <strong id="risk-files">0 / 0</strong></span><strong id="risk-percent">0%</strong></div>
        <progress id="risk-progress" aria-label="<?= tr('Voortgang risicoanalyse', 'Risk analysis progress') ?>" max="100" value="0"></progress>
        <p><?= tr('Huidig bestand:', 'Current file:') ?> <code id="risk-current">—</code></p>
        <p><?= tr('Actieve tijd:', 'Active time:') ?> <strong id="risk-elapsed">00:00</strong> · <?= tr('Schatting resterend:', 'Estimated remaining:') ?> <strong id="risk-remaining">—</strong></p>
        <h3><?= tr('Risicotelling', 'Finding counts') ?></h3>
        <div class="risk-grid">
            <div class="severity-critical"><?= tr('Kritiek', 'Critical') ?><strong id="count-critical">0</strong></div>
            <div class="severity-high"><?= tr('Hoog', 'High') ?><strong id="count-high">0</strong></div>
            <div class="severity-medium"><?= tr('Middel', 'Medium') ?><strong id="count-medium">0</strong></div>
            <div class="severity-low"><?= tr('Laag', 'Low') ?><strong id="count-low">0</strong></div>
            <div><?= tr('Totaal', 'Total') ?><strong id="count-total">0</strong></div>
        </div>
        <h3><?= tr('Analysedekking', 'Analysis coverage') ?></h3>
        <p id="coverage-status" class="notice"><?= tr('Analyse nog niet afgerond.', 'Analysis not completed.') ?></p>
        <dl class="facts">
            <div><dt><?= tr('PHP-kandidaten afgerond', 'PHP candidates completed') ?></dt><dd id="php-complete">0 / 0</dd></div>
            <div><dt><?= tr('PHP onvolledig', 'PHP incomplete') ?></dt><dd id="php-incomplete">0</dd></div>
            <div><dt><?= tr('Onvolledige records', 'Incomplete records') ?></dt><dd id="incomplete-records">0</dd></div>
            <div><dt><?= tr('Mislukte records', 'Failed records') ?></dt><dd id="failed-records">0</dd></div>
            <div><dt><?= tr('Steekproefsgewijze probes', 'Sampled probes') ?></dt><dd id="probe-sampled">0</dd></div>
            <div><dt><?= tr('Overgeslagen inventarisitems', 'Skipped inventory items') ?></dt><dd id="skipped-records">0</dd></div>
        </dl>
        <p class="muted"><?= tr('Statische PHP-analyse en begrensde bestandscontrole; geen volledige archief-, database-, shell- of serveranalyse. Indicatoren zijn geen bewijs van malware; 100% voortgang is geen schoonverklaring.', 'Static PHP analysis and bounded file inspection; no complete archive, database, shell or server analysis. Indicators are not proof of malware; 100% progress is not a clean-site certificate.') ?></p>
        <details class="performance-details">
            <summary><?= tr('Prestatiemeting risicoanalyse', 'Risk analysis timing') ?></summary>
            <table><tbody>
                <tr><th scope="row"><?= tr('Actieve batchverwerking', 'Active batch processing') ?></th><td id="tng-risk-active-time"><?= tr('Niet gemeten', 'Not measured') ?></td></tr>
                <tr><th scope="row"><?= tr('Checkpointduur risicoanalyse', 'Risk checkpoint duration') ?></th><td id="tng-risk-checkpoint-time"><?= tr('Niet gemeten', 'Not measured') ?></td></tr>
            </tbody></table>
            <p class="muted"><?= tr('Checkpointduur kan pauzes en wachttijd bevatten.', 'Checkpoint duration may include pauses and waiting time.') ?></p>
        </details>
    </section>
    <section class="card" id="binary-review-section" hidden></section>
    <section class="card" id="findings-section" hidden>
        <h2><?= tr('Gevonden risico’s', 'Risk findings') ?></h2>
        <?php if ($lang === 'en'): ?>
            <p class="muted">Original scanner evidence, descriptions and server diagnostics are currently in Dutch. The English interface does not translate or alter forensic evidence.</p>
        <?php endif; ?>
        <div class="report-controls">
            <label for="severity-filter"><?= tr('Ernst', 'Severity') ?></label>
            <select id="severity-filter" disabled>
                <option value=""><?= tr('Alle ernstniveaus', 'All severity levels') ?></option>
                <option value="critical"><?= tr('Kritiek', 'Critical') ?></option>
                <option value="high"><?= tr('Hoog', 'High') ?></option>
                <option value="medium"><?= tr('Middel', 'Medium') ?></option>
                <option value="low"><?= tr('Laag', 'Low') ?></option>
            </select>
            <div class="report-actions">
                <button type="button" class="secondary" id="previous-page" disabled><?= tr('Vorige', 'Previous') ?></button>
                <button type="button" class="secondary" id="next-page" disabled><?= tr('Volgende', 'Next') ?></button>
                <button type="button" class="secondary" id="reload-report" disabled><?= tr('Vernieuw rapport', 'Reload report') ?></button>
            </div>
        </div>
        <p id="page-status" class="page-status" role="status"><?= tr('Rapport nog niet geladen.', 'Report not loaded yet.') ?></p>
        <div class="table-wrap" id="risk-findings" tabindex="0" role="region" aria-label="<?= tr('Tabel gevonden risico’s', 'Risk findings table') ?>">
            <table class="findings-table">
                <colgroup><col class="finding-level"><col class="finding-path"><col class="finding-category"><col class="finding-context"></colgroup>
                <thead><tr><th scope="col"><?= tr('Ernst / score', 'Severity / score') ?></th><th scope="col"><?= tr('Bestand', 'File') ?></th><th scope="col"><?= tr('Categorie en reden', 'Category and reason') ?></th><th scope="col"><?= tr('Indicatoren en context', 'Indicators and context') ?></th></tr></thead>
                <tbody id="findings-body"></tbody>
            </table>
        </div>
        <p class="report-location"><?= tr('Volledige lokale rapportage:', 'Full local report:') ?> <code id="report-location">—</code></p>
    </section>
</main>
</body>
</html>
