'use strict';

/**
 * HKL Website Forensics Suite
 * Asynchronous Scan Engine
 *
 * Stuurt de batchscan aan via de JSON-API.
 */
class HKLScanEngine {
    constructor(options = {}) {
        this.apiUrl = options.apiUrl ?? '/api.php';
        this.batchSize = HKLScanEngine.clampBatch(options.batchSize ?? 100, 1, 500);
        this.delayMs = Number.isFinite(options.delayMs) ? Math.max(0, options.delayMs) : 25;
        this.adaptive = options.adaptive !== false;
        this.minBatchSize = Math.min(this.batchSize, 25);
        this.maxBatchSize = Math.max(this.batchSize, 250);
        this.nextBatchSize = this.batchSize;
        this.timing = null;

        this.scanId = null;
        this.startedAt = null;
        this.running = false;
        this.cancelled = false;

        this.onStarted = options.onStarted ?? (() => {});
        this.onProgress = options.onProgress ?? (() => {});
        this.onCompleted = options.onCompleted ?? (() => {});
        this.onError = options.onError ?? (() => {});
    }

    /**
     * Start een nieuwe scan en verwerk daarna automatisch
     * alle batches.
     */
    async start(scanPath) {
        const normalizedPath = String(scanPath ?? '').trim();

        if (normalizedPath === '') {
            throw new Error('Geen scanpad opgegeven.');
        }

        if (this.running) {
            throw new Error('Er loopt al een scan.');
        }

        this.running = true;
        this.cancelled = false;
        this.startedAt = Date.now();
        this.nextBatchSize = this.batchSize;
        this.timing = {
            started: performance.now(), start_request_ms: 0, batch_requests_ms: 0,
            wait_ms: 0, batch_count: 0, last_requested_records: 0,
        };

        try {
            const response = await this.timedRequest('start_request_ms', '/api/scan/start', {
                scan_path: normalizedPath,
            });

            if (response.success !== true) {
                throw new Error(
                    response.message ?? 'De scan kon niet worden gestart.'
                );
            }

            this.scanId = response.scan_id;
            const initial = response.progress;
            if (typeof this.scanId !== 'string' || !this.scanId
                || !initial || (initial.scan_id && initial.scan_id !== this.scanId)
                || !['pending', 'running', 'completed'].includes(initial.status)
                || !Number.isSafeInteger(initial.total_files) || !Number.isSafeInteger(initial.processed_files)
                || initial.processed_files < 0 || initial.processed_files > initial.total_files
                || (initial.status === 'completed' && initial.processed_files !== initial.total_files)) {
                throw new Error('Ongeldige initiële inventarisvoortgang.');
            }

            const initialProgress = this.enrichProgress(
                response.progress ?? {}
            );

            this.onStarted({
                scanId: this.scanId,
                progress: initialProgress,
            });

            this.onProgress(initialProgress);

            if (initialProgress.status === 'completed') {
                this.finish(initialProgress);

                return initialProgress;
            }

            return await this.processUntilCompleted(initialProgress);
        } catch (error) {
            this.fail(error);

            throw error;
        }
    }

    /**
     * Verwerk steeds één batch totdat de scan gereed is.
     */
    async processUntilCompleted(initialProgress = null) {
        let previous = initialProgress;
        while (this.running && !this.cancelled) {
            const requested = this.nextBatchSize;
            const start = performance.now();
            const response = await this.timedRequest('batch_requests_ms', '/api/scan/batch', {
                scan_id: this.scanId,
                batch_size: requested,
            });
            const roundtrip = performance.now() - start;
            if (response.success !== true) {
                throw new Error(response.message ?? 'De batch kon niet worden verwerkt.');
            }

            const raw = response.progress;
            if (!raw || (raw.scan_id && raw.scan_id !== this.scanId)
                || !['pending', 'running', 'completed'].includes(raw.status)
                || !Number.isSafeInteger(raw.processed_files) || !Number.isSafeInteger(raw.total_files)
                || raw.processed_files < 0 || raw.processed_files > raw.total_files
                || (previous && raw.total_files !== previous.total_files)
                || (raw.status === 'completed' && raw.processed_files !== raw.total_files)
                || (previous && raw.status !== 'completed' && raw.processed_files <= previous.processed_files)) {
                throw new Error('Ongeldige inventarisvoortgang; de scan is onderbroken.');
            }

            this.timing.batch_count++;
            this.timing.last_requested_records = requested;
            const processed = previous ? raw.processed_files - previous.processed_files : requested;
            if (this.adaptive && raw.status !== 'completed') {
                this.nextBatchSize = HKLScanEngine.adaptBatch(
                    requested, processed, roundtrip, this.minBatchSize, this.maxBatchSize
                );
            }
            const progress = this.enrichProgress(raw);
            this.onProgress(progress);
            previous = progress;

            if (progress.status === 'completed') {
                this.finish(progress);
                return progress;
            }
            if (!this.running || this.cancelled) return null;

            // Yield to the UI without the earlier 150 ms fixed delay.
            const waitStarted = performance.now();
            await this.sleep(this.delayMs);
            this.timing.wait_ms += performance.now() - waitStarted;
        }

        return null;
    }

    static clampBatch(value, min, max) {
        return Math.max(min, Math.min(max, Number.isFinite(value) ? Math.round(value) : min));
    }

    static adaptBatch(requested, processed, roundtripMs, min = 25, max = 250) {
        if (processed < requested || roundtripMs > 2500) {
            // Respect the server's time budget and back off slow requests.
            const target = roundtripMs > 2500 ? Math.floor(requested * 1500 / roundtripMs) : requested;
            return this.clampBatch(Math.min(target, Math.max(processed, min)), min, max);
        }
        if (roundtripMs < 1000 && processed >= requested) {
            return this.clampBatch(Math.ceil(requested * 1.5), min, max);
        }
        return this.clampBatch(requested, min, max);
    }

    async timedRequest(metric, endpoint, payload) {
        const started = performance.now();
        try {
            return await this.request(endpoint, payload);
        } finally {
            if (this.timing) this.timing[metric] += performance.now() - started;
        }
    }

    browserPerformance() {
        if (!this.timing) return null;
        const {started, ...timing} = this.timing;
        const elapsed = Math.max(0, performance.now() - started);
        return {
            ...timing,
            elapsed_ms: elapsed,
            other_ms: Math.max(0, elapsed - timing.start_request_ms - timing.batch_requests_ms - timing.wait_ms),
            next_batch_size: this.nextBatchSize,
        };
    }

    /**
     * Lees de actuele voortgang zonder een batch te verwerken.
     */
    async getProgress() {
        if (!this.scanId) {
            throw new Error('Er is nog geen scan-ID beschikbaar.');
        }

        const response = await this.request('/api/scan/progress', {
            scan_id: this.scanId,
        });

        if (response.success !== true) {
            throw new Error(
                response.message ?? 'Voortgang kon niet worden gelezen.'
            );
        }

        return this.enrichProgress(response.progress ?? {});
    }

    /**
     * Stop het automatisch aanvragen van nieuwe batches.
     *
     * De reeds verwerkte scanresultaten blijven behouden.
     */
    cancel() {
        this.cancelled = true;
        this.running = false;
    }

    finish(progress) {
        this.running = false;
        this.cancelled = false;

        this.onCompleted(progress);
    }

    fail(error) {
        this.running = false;

        const normalizedError = error instanceof Error
            ? error
            : new Error(String(error));

        this.onError(normalizedError);
    }

    /**
     * Voeg browserberekeningen toe, waaronder verstreken
     * en geschatte resterende tijd.
     */
    enrichProgress(progress) {
        const total = Number(progress.total_files ?? 0);
        const processed = Number(progress.processed_files ?? 0);

        const percentage = total > 0
            ? Math.min(100, (processed / total) * 100)
            : Number(progress.percentage ?? 0);

        const elapsedSeconds = this.startedAt
            ? Math.max(0, (Date.now() - this.startedAt) / 1000)
            : 0;

        let remainingSeconds = null;

        if (
            processed > 0
            && total > processed
            && elapsedSeconds > 0
        ) {
            const secondsPerFile = elapsedSeconds / processed;

            remainingSeconds = Math.round(
                (total - processed) * secondsPerFile
            );
        }

        return {
            ...progress,
            total_files: total,
            processed_files: processed,
            failed_files: Number(progress.failed_files ?? 0),
            percentage: Math.round(percentage * 100) / 100,
            elapsed_seconds: Math.round(elapsedSeconds),
            remaining_seconds: remainingSeconds,
            elapsed_human: this.formatDuration(elapsedSeconds),
            browser_performance: this.browserPerformance(),
            remaining_human: remainingSeconds === null
                ? 'Wordt berekend…'
                : this.formatDuration(remainingSeconds),
        };
    }

    /**
     * Voer een JSON-aanvraag uit.
     */
    async request(endpoint, payload) {
        const response = await fetch(
            `${this.apiUrl}?endpoint=${encodeURIComponent(endpoint)}`,
            {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json',
                    'Accept': 'application/json',
                    'X-Requested-With': 'XMLHttpRequest',
                },
                body: JSON.stringify(payload),
                cache: 'no-store',
            }
        );

        let data;

        try {
            data = await response.json();
        } catch {
            throw new Error(
                `De server gaf geen geldig JSON-antwoord `
                + `(HTTP ${response.status}).`
            );
        }

        if (!response.ok) {
            throw new Error(
                data.message
                ?? `API-aanvraag mislukt (HTTP ${response.status}).`
            );
        }

        return data;
    }

    sleep(milliseconds) {
        return new Promise((resolve) => {
            window.setTimeout(resolve, milliseconds);
        });
    }

    formatDuration(seconds) {
        const totalSeconds = Math.max(0, Math.round(seconds));

        const hours = Math.floor(totalSeconds / 3600);
        const minutes = Math.floor((totalSeconds % 3600) / 60);
        const remainingSeconds = totalSeconds % 60;

        if (hours > 0) {
            return [
                String(hours).padStart(2, '0'),
                String(minutes).padStart(2, '0'),
                String(remainingSeconds).padStart(2, '0'),
            ].join(':');
        }

        return [
            String(minutes).padStart(2, '0'),
            String(remainingSeconds).padStart(2, '0'),
        ].join(':');
    }
}

if (typeof module !== 'undefined' && module.exports) {
    module.exports = HKLScanEngine;
} else {
    window.HKLScanEngine = HKLScanEngine;
}