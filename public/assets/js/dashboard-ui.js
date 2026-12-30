'use strict';

const HKLDashboardUI = (() => {
    const levels = Object.freeze({critical: 'Kritiek', high: 'Hoog', medium: 'Middel', low: 'Laag'});
    const number = value => Number.isFinite(value) ? value.toLocaleString('nl-NL') : '—';
    const percent = value => Number.isFinite(value) ? Math.max(0, Math.min(100, value)).toFixed(2).replace('.', ',') + '%' : '—';
    const seconds = value => Number.isFinite(value) && value >= 0
        ? value.toLocaleString('nl-NL', {minimumFractionDigits: 2, maximumFractionDigits: 2}) + ' s' : 'Niet gemeten';
    function checkpointSeconds(p) {
        if (typeof p?.started_at !== 'string' || typeof (p.completed_at ?? p.updated_at) !== 'string') return null;
        const start = Date.parse(p.started_at);
        const end = Date.parse(p.completed_at ?? p.updated_at);
        return Number.isFinite(start) && Number.isFinite(end) && end >= start ? (end - start) / 1000 : null;
    }
    const severity = key => Object.hasOwn(levels, key) ? levels[key] : 'Onbekend';
    const statuses = Object.freeze({pending: 'Gereed om te starten', running: 'Bezig', completed: 'Afgerond', inventory: 'Inventarisatie', 'risk-analysis': 'Risicoanalyse'});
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
        append(score, 'small', 'Zekerheid (indicatief): ' + (Number.isFinite(finding.confidence) ? finding.confidence + '%' : '—'));
        if (finding.score_basis) append(score, 'small', finding.score_basis === 'metadata' ? 'Bestandskenmerk'
            : finding.score_basis === 'php-patterns' ? 'PHP-analyse' : String(finding.score_basis));
        cell(finding.path, 'code');
        const category = cell((Array.isArray(finding.categories) ? finding.categories : [finding.category ?? '—']).join(', '), 'strong');
        append(category, 'p', finding.reason ?? '');
        const context = cell(join(finding.indicators) || '—');
        const details = [];
        if (finding.analysis_status === 'incomplete') details.push('Analyse onvolledig – handmatige controle nodig.');
        if (finding.probe_status === 'sampled') details.push('Steekproefsgewijze bestandscontrole.');
        if (finding.marker_context) details.push('Markercontext: ' + finding.marker_context);
        if (join(finding.reductions)) details.push('Contextverlagingen: ' + join(finding.reductions));
        if (details.length) append(context, 'p', details.join(' '));
        if (Array.isArray(finding.evidence) && finding.evidence.length > 1) {
            const expand = doc.createElement('details');
            append(expand, 'summary', finding.evidence.length + ' onderliggende bevindingen');
            for (const entry of finding.evidence) {
                if (!entry || typeof entry !== 'object') continue;
                append(expand, 'p', [
                    entry.category, severity(entry.severity), Number.isFinite(entry.score) ? 'Score: ' + entry.score : '',
                    entry.reason, join(entry.indicators),
                    join(entry.reductions) ? 'Contextverlagingen: ' + join(entry.reductions) : '',
                    entry.analysis_status === 'incomplete' ? 'Analyse onvolledig' : ''
                ].filter(Boolean).join(' — '));
            }
            context.appendChild(expand);
        }
        return row;
    }
    return Object.freeze({number, percent, seconds, checkpointSeconds, status, renderFindingRow});
})();
if (typeof module !== 'undefined' && module.exports) module.exports = HKLDashboardUI;
else window.HKLDashboardUI = HKLDashboardUI;
