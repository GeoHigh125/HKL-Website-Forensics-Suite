<?php
/** Shared findings presentation. TNG pages via its API; MediaWiki pages local data. */
?>
<section class="card" id="findings-section" hidden>
    <h2>Gevonden risico's</h2>
    <div class="report-controls">
        <label for="severity-filter">Ernst</label>
        <select id="severity-filter" disabled>
            <option value="">Alle ernstniveaus</option>
            <option value="critical">Kritiek</option>
            <option value="high">Hoog</option>
            <option value="medium">Middel</option>
            <option value="low">Laag</option>
        </select>
        <div class="report-actions">
            <button type="button" id="previous-page" class="secondary" disabled>Vorige</button>
            <button type="button" id="next-page" class="secondary" disabled>Volgende</button>
            <button type="button" id="reload-report" class="secondary" disabled><?= $dashboardReportServerSide ? 'Vernieuw rapport' : 'Vernieuw weergave' ?></button>
        </div>
    </div>
    <p id="page-status" class="page-status" role="status">Rapport nog niet geladen.</p>
    <div class="table-wrap" id="risk-findings" tabindex="0" role="region" aria-label="Tabel gevonden risico’s">
        <table class="findings-table">
            <colgroup><col class="finding-level"><col class="finding-path"><col class="finding-category"><col class="finding-context"></colgroup>
            <thead><tr><th scope="col">Ernst / score</th><th scope="col">Bestand</th><th scope="col">Categorie en reden</th><th scope="col">Indicatoren en context</th></tr></thead>
            <tbody id="findings-body"></tbody>
        </table>
    </div>
    <p class="report-location">Volledige lokale rapportage: <code id="report-location">—</code></p>
</section>
