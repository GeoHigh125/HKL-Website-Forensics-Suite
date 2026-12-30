'use strict';

const MW_UI = typeof module !== 'undefined' && module.exports
    ? require('./dashboard-ui.js') : window.HKLDashboardUI;

/** Presentation only: works with the existing MediaWiki API and scan engines. */
class HKLScanDashboard {
    constructor(containerId, doc = document) {
        this.doc = doc;
        this.container = this.el(containerId);
        this.riskContainer = this.el('risk-dashboard');
        if (!this.container || !this.riskContainer) throw new Error('Dashboardcontainer ontbreekt.');
        this.busy = false;
        this.riskCompleted = false;
        this.reportLoaded = false;
        this.findings = [];
        this.offset = 0;
        this.pageSize = 25;
        this.el('severity-filter').addEventListener('change', () => { this.offset = 0; this.renderPage(); });
        this.el('reload-report').addEventListener('click', () => { this.offset = 0; this.renderPage(); });
        this.el('previous-page').addEventListener('click', () => {
            this.offset = Math.max(0, this.offset - this.pageSize);
            this.renderPage();
        });
        this.el('next-page').addEventListener('click', () => {
            this.offset += this.pageSize;
            this.renderPage();
        });
        this.updateReportControls(0);
    }

    el(id) { return this.doc.getElementById(id); }
    setText(id, value) { const el = this.el(id); if (el) el.textContent = String(value ?? '—'); }
    show(id, visible = true) { this.el(id).hidden = !visible; }
    setBusy(busy) {
        this.busy = busy;
        this.el('mw-start-button').disabled = busy;
        this.el('scan_path').disabled = busy;
    }

    beginScan() {
        this.setBusy(true);
        this.riskCompleted = false;
        this.reportLoaded = false;
        this.findings = [];
        this.offset = 0;
        this.el('findings-body').replaceChildren();
        this.setText('report-location', '—');
        this.el('severity-filter').value = '';
        this.updateReportControls(0);
        this.show('mw-operation-error', false);
        this.show('findings-section', false);
        this.show('risk-dashboard', false);
        this.show('scan-dashboard');
        this.container.classList.remove('scan-error', 'scan-completed');
        this.riskContainer.classList.remove('scan-error', 'scan-completed');
        this.el('scan-progress-bar').removeAttribute('value');
        for (const id of ['mw-scan-id', 'mw-inventory-total', 'mw-inventory-failed', 'scan-current', 'scan-remaining']) this.setText(id, '—');
        this.setText('mw-version', 'Niet gerapporteerd');
        this.setText('scan-status', 'Inventaris wordt opgebouwd');
        this.setText('scan-phase', 'Inventarisatie');
        this.setText('scan-files', '—');
        this.setText('scan-percent', '—');
        this.setText('scan-elapsed', '00:00');
        this.setText('mw-incomplete-findings', 'Niet gerapporteerd');
        this.setText('risk-status', 'Niet gestart');
        this.setText('risk-phase', '—');
        this.setText('risk-files', '—');
        this.setText('risk-percent', '—');
        this.setText('risk-current', '—');
        this.setText('mw-risk-elapsed', 'Niet gemeten');
        for (const id of ['risk-critical', 'risk-high', 'risk-medium', 'risk-low', 'risk-total', 'mw-risk-processed', 'mw-risk-failed']) this.setText(id, '—');
        this.setText('mw-coverage-status', 'Analyse nog niet afgerond.');
        this.updateProgress('risk-progress-bar', 0);
        this.setText('mw-operation-status', 'Inventarisatie wordt gestart.');
        const old = this.el('scan-performance-details');
        if (old) old.remove();
        this.lastPerformanceRender = -Infinity;
    }

    updateProgress(id, value) {
        const bar = this.el(id);
        if (!bar) return;
        if (Number.isFinite(value)) bar.value = Math.max(0, Math.min(100, value));
        else bar.removeAttribute('value');
    }

    update(progress) {
        this.show('scan-dashboard');
        this.setText('mw-scan-id', progress.scan_id);
        this.setText('mw-version', progress.version || 'Niet gerapporteerd');
        this.setText('mw-inventory-total', MW_UI.number(progress.total_files));
        this.setText('mw-inventory-failed', MW_UI.number(progress.failed_files));
        this.setText('scan-status', MW_UI.status(progress.status));
        this.setText('scan-phase', progress.status === 'completed' ? 'Inventarisatie' : MW_UI.status(progress.phase));
        this.setText('scan-files', MW_UI.number(progress.processed_files) + ' / ' + MW_UI.number(progress.total_files));
        this.setText('scan-current', progress.current_file ?? progress.last_file ?? '—');
        this.setText('scan-percent', MW_UI.percent(progress.percentage));
        this.setText('scan-elapsed', progress.elapsed_human ?? '—');
        this.setText('scan-remaining', progress.status === 'completed' ? '00:00' : progress.remaining_human ?? '—');
        this.updateProgress('scan-progress-bar', progress.percentage);
        this.updatePerformance(progress);
        this.container.classList.remove('scan-error');
        if (progress.status === 'completed') this.container.classList.add('scan-completed');
        else this.container.classList.remove('scan-completed');
    }

    updatePerformance(progress) {
        const server = progress.performance;
        const browser = progress.browser_performance;
        if (!server && !browser) return;
        const now = performance.now();
        if (progress.status === 'running' && now - (this.lastPerformanceRender ?? -Infinity) < 1000) return;
        this.lastPerformanceRender = now;

        let details = this.doc.getElementById('scan-performance-details');
        if (!details) {
            details = this.doc.createElement('details');
            details.id = 'scan-performance-details';
            details.className = 'performance-details';
            const title = this.doc.createElement('summary');
            title.textContent = 'Prestatiemeting inventarisatie';
            details.appendChild(title);
            const table = this.doc.createElement('table');
            table.id = 'scan-performance-table';
            details.appendChild(table);
            this.container.appendChild(details);
        }
        const table = this.doc.getElementById('scan-performance-table');
        table.replaceChildren();
        const seconds = value => MW_UI.seconds(Number.isFinite(value) ? value / 1000 : null);
        const number = value => Number.isFinite(value) ? value.toLocaleString('nl-NL') : 'Niet gemeten';
        const lines = [
            ['Scan-ID', progress.scan_id ?? '—'],
            ['Totale browsertijd', seconds(browser?.elapsed_ms)],
            ['Browser: startaanvraag', seconds(browser?.start_request_ms)],
            ['Browser: batchaanvragen', seconds(browser?.batch_requests_ms)],
            ['Browser: werkelijke wachttijd', seconds(browser?.wait_ms)],
            ['Browser: overige tijd', seconds(browser?.other_ms)],
            ['Aantal batches', number(server?.batch_count ?? browser?.batch_count)],
            ['Laatste aangevraagde batchgrootte', number(browser?.last_requested_records)],
            ['PHP: bestandenlijst verzamelen', seconds(server?.collection_ms)],
            ['PHP: batchverwerking (excl. laatste checkpoint-write)', seconds(server?.batch_compute_ms)],
            ['PHP: manifest inlezen', seconds(server?.manifest_read_ms)],
            ['PHP: checkpoint inlezen', seconds(server?.progress_read_ms)],
            ['PHP: classificatie', seconds(server?.classification_ms)],
            ['PHP: metadata incl. MIME', seconds(server?.metadata_ms)],
            ['PHP: volledige SHA-256', seconds(server?.sha256_ms)],
            ['PHP: inventarisrecords opslaan', seconds(server?.inventory_write_ms)],
            ['PHP: hoogste gemeten geheugengebruik per batch', Number.isFinite(server?.peak_memory_bytes)
                ? (server.peak_memory_bytes / 1048576).toFixed(1) + ' MiB' : 'Niet gemeten'],
            ['Gemeten records', server ? number(server.observed_records) + ' vanaf offset ' + number(server.observed_from_processed_files) : 'Niet gemeten']
        ];
        for (const [label, value] of lines) {
            const row = this.doc.createElement('tr');
            const left = this.doc.createElement('th');
            left.scope = 'row';
            left.textContent = label;
            const right = this.doc.createElement('td');
            right.textContent = value;
            row.appendChild(left);
            row.appendChild(right);
            table.appendChild(row);
        }
    }

    completed(progress) {
        this.update(progress);
        this.setText('mw-operation-status', 'Inventarisatie afgerond. Risicoanalyse wordt gestart.');
    }

    error(message) {
        this.container.classList.add('scan-error');
        this.container.classList.remove('scan-completed');
        this.setText('scan-status', 'Onderbroken');
        this.setText('mw-operation-status', 'Inventarisatie onderbroken.');
        this.setText('mw-operation-error', message || 'De inventarisatie is mislukt.');
        this.show('mw-operation-error');
    }

    updateRisk(progress) {
        this.show('risk-dashboard');
        this.riskContainer.classList.remove('scan-error');
        this.riskCompleted = progress.status === 'completed';
        if (this.riskCompleted) this.riskContainer.classList.add('scan-completed');
        else this.riskContainer.classList.remove('scan-completed');
        this.setText('risk-status', MW_UI.status(progress.status));
        this.setText('risk-phase', progress.status === 'completed' ? 'Risicoanalyse' : MW_UI.status(progress.phase));
        this.setText('risk-files', MW_UI.number(progress.processed_records) + ' / ' + MW_UI.number(progress.total_records));
        this.setText('risk-current', progress.current_file ?? progress.last_file ?? '—');
        this.setText('risk-percent', MW_UI.percent(progress.percentage));
        this.updateProgress('risk-progress-bar', progress.percentage);
        this.setText('mw-risk-elapsed', MW_UI.seconds(MW_UI.checkpointSeconds(progress)));
        for (const level of ['critical', 'high', 'medium', 'low']) this.setText('risk-' + level, MW_UI.number(progress[level]));
        this.setText('risk-total', MW_UI.number(progress.findings));
        this.setText('mw-risk-processed', MW_UI.number(progress.processed_records));
        this.setText('mw-risk-failed', MW_UI.number(progress.failed_records));
        this.setText('mw-incomplete-findings', 'Rapport nog niet geladen');
        this.setText('mw-coverage-status', this.riskCompleted
            ? 'Risicoanalyse afgerond binnen de bestaande analysescope; volledige dekking niet afzonderlijk gerapporteerd.'
            : 'Analyse nog niet afgerond.');
        this.setText('mw-operation-status', this.riskCompleted ? 'Risicoanalyse afgerond; rapport wordt geladen.' : 'Risicoanalyse loopt.');
    }

    completedRisk(progress, findings) {
        this.updateRisk(progress);
        this.show('findings-section');
        this.el('findings-body').replaceChildren();
        if (progress.status !== 'completed' || !Array.isArray(findings)
            || !Number.isSafeInteger(progress.findings) || findings.length !== progress.findings
            || findings.some(row => !row || typeof row !== 'object')) {
            this.riskError('Het aantal geladen bevindingen komt niet overeen met de risicotelling. Raadpleeg het lokale rapport.');
            return;
        }
        // Keep the entire report available; filter and page only for display.
        this.findings = findings.slice();
        this.reportLoaded = true;
        this.offset = 0;
        this.el('severity-filter').value = '';
        this.setText('mw-incomplete-findings', MW_UI.number(this.findings.filter(row => row.analysis_status === 'incomplete').length));
        this.setText('report-location', typeof progress.scan_id === 'string'
            ? 'storage/scans/' + progress.scan_id + '/ (findings.jsonl en risk-summary.json)' : 'storage/scans/');
        this.setText('mw-operation-status', 'Risicoanalyse afgerond. Dit is geen schoonverklaring.');
        this.renderPage();
    }

    riskError(message) {
        this.show('risk-dashboard');
        this.show('mw-operation-error');
        this.setText('mw-operation-error', message || 'Risicoanalyse of rapportaanvraag mislukt.');
        this.setText('mw-operation-status', this.riskCompleted ? 'Risicoanalyse afgerond; eindrapport niet geladen.' : 'Risicoanalyse onderbroken.');
        if (!this.riskCompleted) {
            this.riskContainer.classList.add('scan-error');
            this.riskContainer.classList.remove('scan-completed');
            this.setText('risk-status', 'Onderbroken');
            this.setText('mw-coverage-status', 'Analyse niet volledig afgerond. Raadpleeg de foutmelding.');
        }
        this.reportLoaded = false;
        this.findings = [];
        this.offset = 0;
        this.el('findings-body').replaceChildren();
        this.show('findings-section');
        this.setText('page-status', 'Geen eindrapport geladen. Dit betekent niet dat er geen bevindingen zijn.');
        this.updateReportControls(0);
    }

    updateReportControls(total) {
        for (const id of ['severity-filter', 'reload-report']) this.el(id).disabled = !this.reportLoaded;
        this.el('previous-page').disabled = !this.reportLoaded || this.offset === 0;
        this.el('next-page').disabled = !this.reportLoaded || this.offset + this.pageSize >= total;
    }

    renderPage() {
        if (!this.reportLoaded) return;
        const level = this.el('severity-filter').value;
        const rows = level ? this.findings.filter(row => row.severity === level) : this.findings;
        const lastOffset = Math.max(0, Math.floor((rows.length - 1) / this.pageSize) * this.pageSize);
        this.offset = Math.min(this.offset, lastOffset);
        const page = rows.slice(this.offset, this.offset + this.pageSize);
        const body = this.el('findings-body');
        body.replaceChildren();
        for (const finding of page) body.appendChild(MW_UI.renderFindingRow(this.doc, finding));
        this.setText('page-status', page.length
            ? 'Bevindingen ' + MW_UI.number(this.offset + 1) + '–' + MW_UI.number(this.offset + page.length) + ' van ' + MW_UI.number(rows.length) + '.'
            : 'Geen bevindingen voor dit filter. Dit is geen schoonverklaring.');
        this.updateReportControls(rows.length);
    }
}

if (typeof module !== 'undefined' && module.exports) module.exports = HKLScanDashboard;
else window.HKLScanDashboard = HKLScanDashboard;
