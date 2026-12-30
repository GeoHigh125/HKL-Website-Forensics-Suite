'use strict';

const TNG_UI = typeof module !== 'undefined' && module.exports
    ? require('./standalone-ui.js') : window.TNGStandaloneUI;
const TNG_LANGUAGE = typeof module !== 'undefined' && module.exports
    ? require('./standalone-language.js') : window.TNGStandaloneLanguage;
const t = TNG_LANGUAGE.text;

const TNG_ID = /^HKL-TNG-\d{8}-\d{6}-[a-f0-9]{10}$/;
const TNG_LEVELS = {critical: t("Kritiek"), high: t("Hoog"), medium: t("Middel"), low: t("Laag")};

function newTngScanId(now = new Date(), random = globalThis.crypto) {
    const stamp = now.toISOString().slice(0, 19).replace(/[-:]/g, '').replace('T', '-');
    const suffix = Array.from(random.getRandomValues(new Uint8Array(5)), n => n.toString(16).padStart(2, '0')).join('');
    return 'HKL-TNG-' + stamp + '-' + suffix;
}

class HKLTngApi {
    constructor(fetcher = globalThis.fetch.bind(globalThis)) {
        this.fetcher = fetcher;
    }

    async call(action, payload) {
        const response = await this.fetcher('/tng-api.php?action=' + encodeURIComponent(action), {
            method: 'POST',
            headers: {'Content-Type': 'application/json', 'X-HKL-Local': '1'},
            credentials: 'same-origin',
            cache: 'no-store',
            body: JSON.stringify(payload)
        });
        let data;
        try {
            data = await response.json();
        } catch {
            throw new Error(t("Geen geldig JSON-antwoord van de lokale PHP-server (HTTP ") + response.status + ').');
        }
        if (!response.ok || data?.success !== true) {
            throw new Error(typeof data?.message === 'string' ? t("De TNG-aanvraag is mislukt.") + ' ' + data.message : t("De TNG-aanvraag is mislukt."));
        }
        if (data.scan_id !== payload.scan_id) {
            throw new Error(t("De API retourneerde een ander scan-ID."));
        }
        return data;
    }
}

/** Batch orchestration, separated from DOM rendering for regression tests. */
class HKLTngRunner {
    constructor(api, callbacks = {}) {
        this.api = api;
        this.callbacks = callbacks;
        this.running = false;
        this.pauseRequested = false;
        this.scanId = null;
    }

    pause() {
        if (this.running) this.pauseRequested = true;
    }

    async run(id, settings = null) {
        if (this.running) throw new Error(t("Er loopt al een TNG-scan in dit tabblad."));
        if (!TNG_ID.test(id)) throw new Error(t("Ongeldig TNG-scan-ID."));
        if (settings !== null && (!settings || Object.keys(settings).length !== 1
            || typeof settings.scan_path !== 'string' || !settings.scan_path.trim())) {
            throw new Error(t("Ongeldige standaard-TNG-instellingen."));
        }
        this.running = true;
        this.pauseRequested = false;
        this.scanId = id;
        try {
            if (settings !== null) {
                this.callbacks.onInventoryStart?.(id);
                const started = await this.api.call('start', {scan_id: id, scan_path: settings.scan_path});
                this.callbacks.onInventory?.(started.inventory);
            }
            const opened = await this.api.call('open', {scan_id: id});
            this.callbacks.onInventory?.(opened.inventory);
            let progress = this.validateProgress(opened.progress, id);
            this.callbacks.onProgress?.(progress);
            while (progress.status !== 'completed' && !this.pauseRequested) {
                const previous = progress.processed_records;
                const result = await this.api.call('batch', {scan_id: id, batch_size: 100});
                progress = this.validateProgress(result.progress, id);
                if (progress.status !== 'completed' && progress.processed_records <= previous) {
                    throw new Error(t("De batch maakte geen voortgang. Open de scan opnieuw."));
                }
                this.callbacks.onProgress?.(progress);
                // Give the browser time to render and process a pause click.
                if (progress.status !== 'completed' && !this.pauseRequested) {
                    await new Promise(resolve => setTimeout(resolve, 40));
                }
            }
            return {progress, paused: progress.status !== 'completed'};
        } finally {
            this.running = false;
        }
    }

    validateProgress(progress, id) {
        if (!progress || progress.platform !== 'TNG' || progress.scan_id !== id
            || progress.map_profile !== 'standard' || progress.include_hkl_iocs !== false
            || progress.distribution_policy !== 'tng-standard-v1'
            || !['pending', 'running', 'completed'].includes(progress.status)
            || !Number.isSafeInteger(progress.processed_records) || !Number.isSafeInteger(progress.total_records)
            || progress.processed_records < 0 || progress.total_records < progress.processed_records
            || !Number.isFinite(progress.percentage) || progress.percentage < 0 || progress.percentage > 100
            || (progress.status === 'completed' && progress.processed_records !== progress.total_records)) {
            throw new Error(t("Ongeldige TNG-voortgang ontvangen."));
        }
        return progress;
    }
}

class HKLTngDashboard {
    constructor(doc = document, api = new HKLTngApi(), storage = null) {
        this.doc = doc;
        this.api = api;
        this.storage = storage;
        this.scanId = null;
        this.binaryReview = typeof window !== 'undefined'
            ? window.HKLBinaryReview?.mount(doc, api) : null;
        this.busy = false;
        this.finished = false;
        this.reportBusy = false;
        this.page = null;
        this.history = [];
        this.runner = new HKLTngRunner(api, {
            onInventoryStart: () => this.set('operation-status', t("Padinventaris wordt opgebouwd; wacht op de server.")),
            onInventory: p => this.renderInventory(p),
            onProgress: p => this.renderProgress(p)
        });
        this.el('tng-start-form').addEventListener('submit', event => {
            event.preventDefault();
            if (this.busy || this.reportBusy) return;
            try {
                const settings = {
                    scan_path: this.el('scan_path').value.trim()
                };
                if (!settings.scan_path) throw new Error(t("Geef een lokaal scanpad op."));
                void this.run(newTngScanId(), settings);
            } catch (error) {
                this.showError(error);
            }
        });
        this.el('language-form').addEventListener('submit', event => { if (this.busy || this.reportBusy) event.preventDefault(); });
        this.el('tng-resume-form').addEventListener('submit', event => {
            event.preventDefault();
            void this.run(this.el('resume_id').value.trim(), null);
        });
        this.el('pause-button').addEventListener('click', () => {
            this.runner.pause();
            this.el('pause-button').disabled = true;
            this.set('operation-status', t("Pauze aangevraagd; de huidige stap wordt eerst veilig afgerond."));
        });
        this.el('severity-filter').addEventListener('change', () => void this.firstPage());
        this.el('reload-report').addEventListener('click', () => void this.firstPage());
        this.el('previous-page').addEventListener('click', () => {
            if (this.history.length && !this.reportBusy) {
                void this.loadPage(this.history[this.history.length - 1], this.history.slice(0, -1));
            }
        });
        this.el('next-page').addEventListener('click', () => {
            if (this.page?.has_more && !this.reportBusy) {
                void this.loadPage(this.page.offset + this.page.items.length, [...this.history, this.page.offset]);
            }
        });
        try {
            const saved = this.storage?.getItem('hkl-tng-standard-last-scan-id');
            if (TNG_ID.test(saved ?? '')) {
                this.el('resume_id').value = saved;
                this.el('resume-panel').open = true;
            }
        } catch { /* Storage can be disabled. Manual scan ID remains available. */ }
    }

    el(id) { return this.doc.getElementById(id); }
    set(id, value) { this.el(id).textContent = String(value ?? '—'); }
    show(id, visible = true) { this.el(id).hidden = !visible; }
    number(value) { return Number.isFinite(value) ? value.toLocaleString(TNG_LANGUAGE.locale) : '—'; }
    showError(error) {
        this.set('operation-error', error instanceof Error ? error.message : String(error));
        this.show('operation-error');
    }
    clearError() { this.show('operation-error', false); }

    lockControls() {
        for (const id of ['scan_path', 'start-button', 'resume_id', 'resume-button', 'language-select', 'language-apply']) {
            this.el(id).disabled = this.busy || this.reportBusy;
        }
        this.show('pause-button', this.busy);
        this.el('pause-button').disabled = this.runner.pauseRequested;
        this.el('severity-filter').disabled = !this.finished || this.reportBusy;
        this.el('reload-report').disabled = !this.finished || this.reportBusy;
        this.el('previous-page').disabled = !this.finished || this.reportBusy || this.history.length === 0;
        this.el('next-page').disabled = !this.finished || this.reportBusy || !this.page?.has_more;
    }

    async run(id, settings) {
        if (this.busy || this.reportBusy) return;
        this.clearError();
        if (!TNG_ID.test(id)) {
            this.showError(new Error(t("Gebruik het volledige HKL-TNG-scan-ID uit de scanmap.")));
            return;
        }
        this.binaryReview?.reset();
        this.busy = true;
        this.finished = false;
        this.page = null;
        this.history = [];
        this.scanId = id;
        this.el('resume_id').value = id;
        this.el('resume-panel').open = true;
        try { this.storage?.setItem('hkl-tng-standard-last-scan-id', id); } catch { /* optional */ }
        this.show('inventory-section');
        this.el('inventory-section').classList.remove('scan-completed', 'scan-error');
        this.el('risk-section').classList.remove('scan-completed', 'scan-error');
        this.show('risk-section', false);
        this.show('findings-section', false);
        this.el('inventory-progress').removeAttribute('value');
        this.set('scan-id', id);
        for (const key of ['version', 'profile', 'inventory-count', 'inventory-gaps']) this.set(key, '—');
        this.set('inventory-status', settings ? t("Inventarisatie wordt opgebouwd.") : t("Opgeslagen inventaris wordt geopend."));
        this.set('tng-inventory-checkpoint-time', t("Niet gemeten"));
        this.set('operation-status', t("Scan wordt geopend…"));
        this.el('findings-body').replaceChildren();
        this.runner.pauseRequested = false;
        this.lockControls();
        try {
            const result = await this.runner.run(id, settings);
            if (result.paused) {
                this.set('operation-status', t("Gepauzeerd. Gebruik Open / hervat scan met hetzelfde scan-ID."));
                this.set('risk-status', t("Gepauzeerd – opgeslagen checkpoint behouden"));
            } else {
                this.finished = true;
                this.binaryReview?.reset(id);
                this.set('operation-status', t("Risicoanalyse afgerond. Dit is geen schoonverklaring."));
                this.show('findings-section');
                this.set('report-location', 'storage/scans/' + id + t("/ (findings.jsonl en risk-summary.json)"));
                this.el('severity-filter').value = '';
            }
        } catch (error) {
            this.showError(error);
            this.set('operation-status', t("Onderbroken. Hervat met hetzelfde ID zodra de server beschikbaar is. Als de inventaris niet klaar was, start een nieuwe scan."));
            if (!this.el('risk-section').hidden) {
                this.el('risk-section').classList.remove('scan-completed');
                this.el('risk-section').classList.add('scan-error');
                this.set('risk-status', t("Onderbroken – laatste bevestigde voortgang"));
            } else {
                this.el('inventory-section').classList.remove('scan-completed');
                this.el('inventory-section').classList.add('scan-error');
                this.set('inventory-status', t("Inventaris niet bevestigd; controleer de melding."));
            }
        } finally {
            this.busy = false;
            this.lockControls();
        }
        if (this.finished) await this.firstPage();
    }

    renderInventory(p) {
        if (!p || p.scan_id !== this.scanId || p.platform !== 'TNG' || p.status !== 'completed') {
            throw new Error(t("Geen afgeronde TNG-inventaris ontvangen."));
        }
        const stats = p.statistics ?? {};
        this.el('inventory-progress').value = 100;
        this.el('inventory-section').classList.add('scan-completed');
        this.set('inventory-count', this.number(p.total_files));
        const gaps = (stats.unreadable_files ?? 0) + (stats.skipped_links_or_aliases ?? 0)
            + (stats.skipped_directories ?? 0) + (stats.skipped_entries ?? 0);
        this.set('inventory-gaps', this.number(gaps));
        this.set('inventory-status', t("Padinventaris afgerond"));
        this.set('tng-inventory-checkpoint-time', TNG_UI.seconds(TNG_UI.checkpointSeconds(p)));
    }

    renderProgress(p) {
        this.show('risk-section');
        this.el('risk-section').classList.remove('scan-error');
        if (p.status === 'completed') this.el('risk-section').classList.add('scan-completed');
        else this.el('risk-section').classList.remove('scan-completed');
        this.set('version', p.version || t("Niet herkend"));
        this.set('profile', t("Standaard TNG"));
        this.set('risk-status', p.status === 'completed' ? t("Afgerond") : p.status === 'pending' ? t("Gereed om te starten") : t("Bezig"));
        this.set('risk-files', this.number(p.processed_records) + ' / ' + this.number(p.total_records));
        const percent = Math.max(0, Math.min(100, p.percentage));
        this.el('risk-progress').value = percent;
        this.set('risk-percent', TNG_UI.percent(percent));
        this.set('risk-current', p.current_file ?? p.last_file ?? '—');
        this.set('risk-elapsed', p.elapsed_human);
        this.set('risk-remaining', p.remaining_human);
        this.set('tng-risk-active-time', TNG_UI.seconds(p.active_seconds));
        this.set('tng-risk-checkpoint-time', TNG_UI.seconds(TNG_UI.checkpointSeconds(p)));
        for (const level of Object.keys(TNG_LEVELS)) this.set('count-' + level, this.number(p[level]));
        this.set('count-total', this.number(p.findings));
        this.set('php-complete', this.number(p.php_complete) + ' / ' + this.number(p.php_candidates));
        this.set('php-incomplete', this.number(p.php_incomplete));
        this.set('incomplete-records', this.number(p.incomplete_records));
        this.set('failed-records', this.number(p.failed_records));
        this.set('probe-sampled', this.number(p.probe_sampled));
        const c = p.inventory_coverage ?? {};
        this.set('skipped-records', this.number((c.skipped_links_or_aliases ?? 0) + (c.skipped_directories ?? 0) + (c.skipped_entries ?? 0)));
        this.set('coverage-status', p.status !== 'completed' ? t("Analyse nog niet afgerond.")
            : p.coverage_status === 'limited' ? t("Beperkte analysedekking: bekijk de aantallen steekproeven, onvolledige en overgeslagen onderdelen.")
            : p.coverage_status === 'within-scope' ? t("Afgerond binnen de ingestelde analysescope. Geen schoonverklaring.")
            : t("Analysedekking onbekend; controleer het rapport."));
        if (!this.runner.pauseRequested && p.status !== 'completed') this.set('operation-status', t("Risicoanalyse loopt."));
    }

    async firstPage() { await this.loadPage(0, []); }

    async loadPage(offset, history) {
        if (!this.finished || this.busy || this.reportBusy) return;
        this.reportBusy = true;
        // Never show stale rows for another filter or imply that an error = zero findings.
        this.page = null;
        this.el('findings-body').replaceChildren();
        this.set('page-status', t("Rapportpagina wordt geladen…"));
        this.lockControls();
        try {
            const filter = this.el('severity-filter').value || null;
            const data = await this.api.call('findings', {scan_id: this.scanId, severity: filter, offset, limit: 25});
            const p = data.page;
            if (data.severity !== filter || !p || p.offset !== offset || !Array.isArray(p.items)
                || !Number.isSafeInteger(p.total) || p.total < 0 || p.items.length > 50 || offset + p.items.length > p.total
                || typeof p.has_more !== 'boolean' || (p.has_more && p.items.length === 0)) throw new Error(t("Ongeldige rapportpagina ontvangen."));
            this.page = p;
            this.history = history;
            for (const finding of p.items) this.addFinding(finding);
            this.set('page-status', p.items.length
                ? t("Bevindingen ") + this.number(offset + 1) + '–' + this.number(offset + p.items.length) + t(" van ") + this.number(p.total) + '.'
                : p.total === 0 ? t("Geen bevindingen voor dit filter. Dit is geen schoonverklaring.") : t("Geen bevindingen op deze pagina."));
        } catch (error) {
            this.page = null;
            this.history = [];
            this.el('findings-body').replaceChildren();
            this.set('page-status', t("Rapportpagina niet geladen: ") + (error.message ?? String(error)) + t(" Gebruik Vernieuw rapport."));
        } finally {
            this.reportBusy = false;
            this.lockControls();
        }
    }

    addFinding(finding) {
        this.el('findings-body').appendChild(TNG_UI.renderFindingRow(this.doc, finding));
    }

}

if (typeof module !== 'undefined' && module.exports) {
    module.exports = {newTngScanId, HKLTngApi, HKLTngRunner, HKLTngDashboard};
} else {
    let storage = null;
    try { storage = window.localStorage; } catch { /* optional */ }
    new HKLTngDashboard(document, new HKLTngApi(), storage);
}
