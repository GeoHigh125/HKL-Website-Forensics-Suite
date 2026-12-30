<?php

declare(strict_types=1);

use HKL\Forensics\Core\Application;
use HKL\Forensics\Modules\MediaWiki\MediaWikiScanner;
use HKL\Forensics\Services\ScanService;

$autoloadPath = dirname(__DIR__) . '/vendor/autoload.php';

if (!is_file($autoloadPath)) {
    http_response_code(500);

    exit('Voer eerst composer install uit.');
}

require $autoloadPath;

$config = require dirname(__DIR__) . '/config/app.php';

$app = new Application($config);
$app->registerModule(new MediaWikiScanner());

$defaultScanPath = 'E:\back_HKL_Public_2026-07-07\historischekringlosser.nl\public_html\wiki1';

$scanPath = trim(
    (string) ($_POST['scan_path'] ?? $defaultScanPath)
);

$scanResult = null;
$scanError = null;

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    try {
        $scanService = new ScanService();

        $scanResult = $scanService->scan($scanPath);
    } catch (Throwable $exception) {
        $scanError = $exception->getMessage();
    }
}

/**
 * HTML veilig weergeven.
 */
function e(mixed $value): string
{
    return htmlspecialchars(
        (string) $value,
        ENT_QUOTES | ENT_SUBSTITUTE,
        'UTF-8'
    );
}

/**
 * @param array<string, int> $statistics
 */
function totalDirectories(array $statistics): int
{
    return array_sum($statistics);
}

/**
 * @param array<int, array<string, mixed>> $directories
 *
 * @return array<int, array<string, mixed>>
 */
function unknownDirectories(array $directories): array
{
    return array_values(
        array_filter(
            $directories,
            static fn (array $directory): bool =>
                ($directory['category'] ?? null) === 'unknown'
        )
    );
}

header('Content-Type: text/html; charset=UTF-8');

$statistics = [];

$unknownDirectories = [];

$totalDirectoryCount = 0;

$knownDirectoryCount = 0;

$unknownDirectoryCount = 0;

if (
    is_array($scanResult)
    && ($scanResult['success'] ?? false) === true
) {
    $statistics = $scanResult['statistics'] ?? [];

    $unknownDirectories = unknownDirectories(
        $scanResult['directories'] ?? []
    );

    $totalDirectoryCount = totalDirectories($statistics);

    $unknownDirectoryCount = count($unknownDirectories);

    $knownDirectoryCount = max(
        0,
        $totalDirectoryCount - $unknownDirectoryCount
    );
}
?>
<!doctype html>
<html lang="nl">
<head>
    <meta charset="utf-8">

    <meta
        name="viewport"
        content="width=device-width, initial-scale=1"
    >

    <title>
        <?= e($config['name'] ?? 'HKL Website Forensics Suite') ?>
    </title>

    <link rel="stylesheet" href="/assets/css/dashboard.css?v=0003d-6b">
</head>

<body>
<?php
$dashboardPlatform = 'MediaWiki';
require dirname(__DIR__) . '/resources/views/dashboard_header.php';
?>
<main>
    <section class="card">
        <h2>MediaWiki-scan</h2>
        <p>Scan een stabiele, lokale kopie van je MediaWiki-installatie. Gebruik geen actieve website als scanbron.</p>
        <form id="scan-form" method="post" class="scan-form">
            <label for="scan_path">Scanpad</label>
            <input id="scan_path" name="scan_path" type="text" value="<?= e($scanPath) ?>" required autocomplete="off">
            <div class="form-actions"><button type="submit" id="mw-start-button">Start scan</button></div>
        </form>
        <p id="mw-operation-status" role="status" aria-live="polite">Gereed.</p>
        <p id="mw-operation-error" class="error" role="alert" hidden></p>
    </section>

    <section id="scan-dashboard" class="card" hidden>
        <h2>Inventarisatie</h2>
        <p>Scan-ID: <code id="mw-scan-id">—</code></p>
        <dl class="facts">
            <div><dt>Platform</dt><dd>MediaWiki</dd></div>
            <div><dt>Versie</dt><dd id="mw-version">Niet gerapporteerd</dd></div>
            <div><dt>Bestanden</dt><dd id="mw-inventory-total">—</dd></div>
            <div><dt>Mislukte inventarisrecords</dt><dd id="mw-inventory-failed">—</dd></div>
        </dl>
        <p class="status-line"><span id="scan-status">Gereed</span> · <span id="scan-phase">—</span></p>
        <div class="progress-line"><span>Bestanden: <strong id="scan-files">0 / 0</strong></span><strong id="scan-percent">0%</strong></div>
        <progress id="scan-progress-bar" aria-label="Voortgang inventarisatie" max="100" value="0"></progress>
        <p>Huidig bestand: <code id="scan-current">—</code></p>
        <p>Verstreken tijd: <strong id="scan-elapsed">00:00</strong> · Schatting resterend: <strong id="scan-remaining">—</strong></p>
        <p class="muted">De bestandsinventarisatie berekent SHA-256 per succesvol verwerkt bestand.</p>
    </section>

    <?php if ($scanError !== null): ?>
        <section class="card">
            <div class="message error">
                <strong>De scan kon niet worden uitgevoerd.</strong>

                <br>

                <?= e($scanError) ?>
            </div>
        </section>
    <?php endif; ?>

    <?php if (
        is_array($scanResult)
        && ($scanResult['success'] ?? false) === false
    ): ?>
        <section class="card">
            <div class="message warning">
                <strong>
                    Geen geldige MediaWiki-installatie gevonden.
                </strong>

                <br>

                <?= e($scanResult['message'] ?? '') ?>
            </div>
        </section>
    <?php endif; ?>

    <?php if (
        is_array($scanResult)
        && ($scanResult['success'] ?? false) === true
    ): ?>
        <section class="card">
            <h2>Scanoverzicht</h2>

            <span class="status-badge">
                MediaWiki herkend
            </span>

            <div class="summary-grid">
                <div class="summary-card">
                    <strong>Scan-ID</strong>

                    <div class="value">
                        <?= e($scanResult['scan_id'] ?? '') ?>
                    </div>
                </div>

                <div class="summary-card">
                    <strong>Platform</strong>

                    <div class="value">
                        <?= e($scanResult['platform'] ?? '') ?>
                    </div>
                </div>

                <div class="summary-card">
                    <strong>Versie</strong>

                    <div class="value">
                        <?= e(
                            $scanResult['version']
                            ?: 'Niet herkend'
                        ) ?>
                    </div>
                </div>

                <div class="summary-card">
                    <strong>Scantype</strong>

                    <div class="value">
                        <?= e($scanResult['scan_type'] ?? '') ?>
                    </div>
                </div>

                <div class="summary-card">
                    <strong>Totaal mappen</strong>

                    <div class="value">
                        <?= e($totalDirectoryCount) ?>
                    </div>
                </div>

                <div class="summary-card success">
                    <strong>Bekende mappen</strong>

                    <div class="value">
                        <?= e($knownDirectoryCount) ?>
                    </div>
                </div>

                <div class="summary-card <?= $unknownDirectoryCount > 0
                    ? 'warning'
                    : 'success' ?>"
                >
                    <strong>Onbekende mappen</strong>

                    <div class="value">
                        <?= e($unknownDirectoryCount) ?>
                    </div>
                </div>

                <?php

                if (
                    isset($scanResult['inventory'])
                ) {

                    $inventory = $scanResult['inventory'];

                    require dirname(__DIR__)
                        . '/resources/views/file_inventory.php';

                }
                ?>

            </div>

            <p>
                <strong>Rootpad:</strong>

                <code>
                    <?= e($scanResult['root_path'] ?? '') ?>
                </code>
            </p>

            <p>
                <strong>Gegenereerd:</strong>

                <?= e($scanResult['generated_at'] ?? '') ?>
            </p>
        </section>

        <section class="card">
            <h2>Classificatie</h2>

            <div class="category-grid">
                <?php foreach ($statistics as $category => $count): ?>
                    <div class="category">
                        <div class="category-name">
                            <?= e($category) ?>
                        </div>

                        <div class="category-count">
                            <?= e($count) ?>
                        </div>
                    </div>
                <?php endforeach; ?>
            </div>
        </section>

        <section class="card">
            <h2>
                Onbekende mappen
                (<?= e($unknownDirectoryCount) ?>)
            </h2>

            <?php if ($unknownDirectories === []): ?>
                <p>
                    Alle mappen vallen onder een bekende
                    MediaWiki-categorie.
                </p>
            <?php else: ?>
                <p class="muted">
                    Deze mappen zijn nog niet automatisch geclassificeerd.
                    Dat betekent nog niet dat ze kwaadaardig zijn.
                </p>

                <table>
                    <thead>
                    <tr>
                        <th>Relatief pad</th>
                        <th>Reden</th>
                    </tr>
                    </thead>

                    <tbody>
                    <?php foreach ($unknownDirectories as $directory): ?>
                        <tr>
                            <td>
                                <code>
                                    <?= e(
                                        $directory['relative_path']
                                        ?? ''
                                    ) ?>
                                </code>
                            </td>

                            <td>
                                <?= e($directory['reason'] ?? '') ?>
                            </td>
                        </tr>
                    <?php endforeach; ?>
                    </tbody>
                </table>
            <?php endif; ?>
        </section>
    <?php endif; ?>

    <section id="risk-dashboard" class="card" hidden>
        <h2>Risicoanalyse</h2>
        <p class="status-line"><span id="risk-status">Niet gestart</span> · <span id="risk-phase">—</span></p>
        <div class="progress-line"><span>Bestanden: <strong id="risk-files">0 / 0</strong></span><strong id="risk-percent">0%</strong></div>
        <progress id="risk-progress-bar" aria-label="Voortgang risicoanalyse" max="100" value="0"></progress>
        <p>Huidig bestand: <code id="risk-current">—</code></p>
        <p>Checkpointduur: <strong id="mw-risk-elapsed">Niet gemeten</strong></p>
        <h3>Risicotelling</h3>
        <div class="risk-grid">
            <div class="severity-critical">Kritiek<strong id="risk-critical">0</strong></div>
            <div class="severity-high">Hoog<strong id="risk-high">0</strong></div>
            <div class="severity-medium">Middel<strong id="risk-medium">0</strong></div>
            <div class="severity-low">Laag<strong id="risk-low">0</strong></div>
            <div>Totaal<strong id="risk-total">0</strong></div>
        </div>
        <h3>Analysedekking</h3>
        <p id="mw-coverage-status" class="notice">Analyse nog niet afgerond.</p>
        <dl class="facts">
            <div><dt>Verwerkte risicorecords</dt><dd id="mw-risk-processed">—</dd></div>
            <div><dt>Mislukte risicorecords</dt><dd id="mw-risk-failed">—</dd></div>
            <div><dt>Expliciet onvolledige bevindingen</dt><dd id="mw-incomplete-findings">Niet gerapporteerd</dd></div>
        </dl>
        <p class="muted">Statische bestandsanalyse. MediaWiki rapporteert nog geen afzonderlijke volledige dekkingsteller voor PHP-kandidaten, probes en alle overgeslagen onderdelen. Indicatoren zijn geen bewijs van malware; 100% voortgang is geen schoonverklaring.</p>
    </section>

    <?php
    $dashboardReportServerSide = false;
    require dirname(__DIR__) . '/resources/views/dashboard_findings.php';
    ?>
</main>
<script src="/assets/js/dashboard-ui.js?v=0003d-6b"></script>
<script src="/assets/js/scan-engine.js"></script>
<script src="/assets/js/risk-engine.js?v=0003d-6b"></script>
<script src="/assets/js/scan-dashboard.js?v=0003d-6b"></script>
<script>
    const dashboard = new HKLScanDashboard('scan-dashboard');

    const riskScanner = new HKLRiskEngine({
        apiUrl: '/api.php',
        batchSize: 250,
        onStarted(progress) { dashboard.updateRisk(progress); },
        onProgress(progress) { dashboard.updateRisk(progress); },
        onCompleted(progress, findings) {
            dashboard.completedRisk(progress, findings);
            dashboard.setBusy(false);
        },
        onError(message) {
            dashboard.riskError(message);
            dashboard.setBusy(false);
        }
    });

    const scanner = new HKLScanEngine({
        apiUrl: '/api.php',
        batchSize: 100,
        onStarted(data) { dashboard.update(data.progress); },
        onProgress(progress) { dashboard.update(progress); },
        onCompleted(progress) {
            dashboard.completed(progress);
            // Existing two-phase workflow; report errors are visible rather than
            // leaving an unhandled rejected promise or an apparent empty result.
            riskScanner.start(scanner.scanId).catch(error => {
                riskScanner.running = false;
                dashboard.riskError(error.message);
                dashboard.setBusy(false);
            });
        },
        onError(error) {
            dashboard.error(error.message);
            dashboard.setBusy(false);
        }
    });

    document.getElementById('scan-form').addEventListener('submit', event => {
        event.preventDefault();
        if (dashboard.busy) return;
        dashboard.beginScan();
        scanner.start(document.getElementById('scan_path').value).catch(error => {
            dashboard.error(error.message);
            dashboard.setBusy(false);
        });
    });
</script>
</body>
</html>
