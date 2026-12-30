'use strict';

const TNGStandaloneUI = (() => {
    const language = typeof module !== 'undefined' && module.exports
        ? require('./standalone-language.js') : window.TNGStandaloneLanguage;
    const t = language.text;
    const levels = Object.freeze({critical: t("Kritiek"), high: t("Hoog"), medium: t("Middel"), low: t("Laag")});
    const number = value => Number.isFinite(value) ? value.toLocaleString(language.locale) : '—';
    const percent = value => Number.isFinite(value) ? Math.max(0, Math.min(100, value)).toLocaleString(language.locale, {minimumFractionDigits: 2, maximumFractionDigits: 2}) + '%' : '—';
    const seconds = value => Number.isFinite(value) && value >= 0
        ? value.toLocaleString(language.locale, {minimumFractionDigits: 2, maximumFractionDigits: 2}) + ' s' : t("Niet gemeten");
    function checkpointSeconds(p) {
        if (typeof p?.started_at !== 'string' || typeof (p.completed_at ?? p.updated_at) !== 'string') return null;
        const start = Date.parse(p.started_at);
        const end = Date.parse(p.completed_at ?? p.updated_at);
        return Number.isFinite(start) && Number.isFinite(end) && end >= start ? (end - start) / 1000 : null;
    }
    const severity = key => Object.hasOwn(levels, key) ? levels[key] : t("Onbekend");
    const statuses = Object.freeze({pending: t("Gereed om te starten"), running: t("Bezig"), completed: t("Afgerond"), inventory: t("Inventarisatie"), 'risk-analysis': t("Risicoanalyse")});
    const status = key => Object.hasOwn(statuses, key) ? statuses[key] : '—';
    const join = value => Array.isArray(value) ? value.map(String).join('; ') : '';
    function renderFindingRow(doc, finding) {
        const row = doc.createElement('tr');
        if (Object.hasOwn(levels, finding.severity)) row.className = 'severity-' + finding.severity;
        function append(parent, tag, value) {
            const node = doc.createElement(tag);
            node.textContent = String(value ?? '—');
            parent.appendChild(node);
            return node;
        }
        function cell(value, tag = 'span') {
            const td = doc.createElement('td');
            append(td, tag, value);
            row.appendChild(td);
            return td;
        }
        const score = cell(severity(finding.severity) + ' / ' + (Number.isFinite(finding.score) ? finding.score : '—'), 'strong');
        append(score, 'small', t("Zekerheid (indicatief): ") + (Number.isFinite(finding.confidence) ? finding.confidence + '%' : '—'));
        if (finding.score_basis) append(score, 'small', finding.score_basis === 'metadata' ? t("Bestandskenmerk")
            : finding.score_basis === 'php-patterns' ? t("PHP-analyse") : String(finding.score_basis));
        cell(finding.path, 'code');
        const category = cell((Array.isArray(finding.categories) ? finding.categories : [finding.category ?? '—']).join(', '), 'strong');
        append(category, 'p', finding.reason ?? '');
        const context = cell(join(finding.indicators) || '—');
        const details = [];
        if (finding.analysis_status === 'incomplete') details.push(t("Analyse onvolledig – handmatige controle nodig."));
        if (finding.probe_status === 'sampled') details.push(t("Steekproefsgewijze bestandscontrole."));
        if (finding.marker_context) details.push(t("Markercontext: ") + finding.marker_context);
        if (join(finding.reductions)) details.push(t("Contextverlagingen: ") + join(finding.reductions));
        if (details.length) append(context, 'p', details.join(' '));
        if (Array.isArray(finding.evidence) && finding.evidence.length > 1) {
            const expand = doc.createElement('details');
            append(expand, 'summary', finding.evidence.length + t(" onderliggende bevindingen"));
            for (const entry of finding.evidence) {
                if (!entry || typeof entry !== 'object') continue;
                append(expand, 'p', [
                    entry.category, severity(entry.severity), Number.isFinite(entry.score) ? t("Score: ") + entry.score : '',
                    entry.reason, join(entry.indicators),
                    join(entry.reductions) ? t("Contextverlagingen: ") + join(entry.reductions) : '',
                    entry.analysis_status === 'incomplete' ? t("Analyse onvolledig") : ''
                ].filter(Boolean).join(' — '));
            }
            context.appendChild(expand);
        }
        return row;
    }
    return Object.freeze({number, percent, seconds, checkpointSeconds, status, renderFindingRow});
})();
if (typeof module !== 'undefined' && module.exports) module.exports = TNGStandaloneUI;
else window.TNGStandaloneUI = TNGStandaloneUI;
