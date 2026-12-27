(() => {
    'use strict';
    if (window !== window.top) return;
    const bridge = window.__fullscreenBlobDownloads;
    if (!bridge || typeof bridge.postMessage !== 'function' || !window.fetch
            || !window.AbortController || !window.ReadableStream) return;

    // Keep the protocol limits in sync with BlobDownloads.java.
    const MAX_BYTES = 256 * 1024 * 1024;
    const CHUNK_BYTES = 64 * 1024;
    const MAX_NAME = 4096;
    const MAX_MIME = 255;
    const IDLE_MS = 50_000;
    const fetchBlob = window.fetch.bind(window);
    const post = bridge.postMessage.bind(bridge);
    const encode = window.btoa.bind(window);
    let active = null;

    function refreshTimeout(transfer) {
        clearTimeout(transfer.timer);
        transfer.timer = setTimeout(() => stop(transfer, 'failed', true), IDLE_MS);
    }

    function stop(transfer, reason, notifyNative) {
        if (transfer.stopped) return;
        transfer.stopped = true;
        transfer.controller.abort();
        clearTimeout(transfer.timer);
        if (transfer.pending) {
            transfer.pending.reject();
            transfer.pending = null;
        }
        if (notifyNative) {
            try { post(`abort\n${transfer.id}\n${reason}`); } catch (_) { /* WebView is gone. */ }
        }
    }

    bridge.onmessage = (event) => {
        const transfer = active;
        if (!transfer || transfer.stopped || typeof event.data !== 'string'
                || event.data.length > 64) return;
        const [id, sequence, status] = event.data.split('\n');
        if (id !== transfer.id) return;
        if (sequence === '!') {
            stop(transfer, status, false);
        } else if (status === 'ok' && transfer.pending && sequence === transfer.pending.sequence) {
            const { resolve } = transfer.pending;
            transfer.pending = null;
            refreshTimeout(transfer);
            resolve();
        }
    };

    function send(transfer, type, sequence, payload) {
        return new Promise((resolve, reject) => {
            if (transfer.stopped) {
                reject();
                return;
            }
            transfer.pending = { sequence: String(sequence), resolve, reject };
            refreshTimeout(transfer);
            post(`${type}\n${transfer.id}\n${payload}`);
        });
    }

    function base64(bytes) {
        let binary = '';
        // Avoid exceeding the JS argument limit, even at the maximum chunk size.
        for (let i = 0; i < bytes.length; i += 8192) {
            binary += String.fromCharCode.apply(null, bytes.subarray(i, i + 8192));
        }
        return encode(binary);
    }

    async function download(transfer, href, name) {
        let reader;
        try {
            refreshTimeout(transfer);
            // No await before fetch: resolve the Blob URL before click() returns and the page
            // can remove the anchor or revoke the URL. Fetch is never used for any other scheme.
            const response = await fetchBlob(href, { signal: transfer.controller.signal });
            if (transfer.stopped) return;
            if (!response.ok || !response.body) throw new Error('Blob response unavailable');
            const length = response.headers.get('content-length');
            const size = length !== null && /^\d+$/.test(length) ? Number(length) : -1;
            if (size > MAX_BYTES) {
                stop(transfer, 'too_large', true);
                return;
            }
            const mime = (response.headers.get('content-type') || '').split(';', 1)[0].trim().slice(0, MAX_MIME);
            await send(transfer, 'start', -1, `${size}\n${mime}\n${name}`);
            reader = response.body.getReader();
            let total = 0;
            let sequence = 0;
            while (!transfer.stopped) {
                const { value, done } = await reader.read();
                if (transfer.stopped) return;
                if (done) break;
                total += value.length;
                if (total > MAX_BYTES) {
                    stop(transfer, 'too_large', true);
                    return;
                }
                if (size !== -1 && total > size) throw new Error('Invalid Blob length');
                for (let i = 0; i < value.length; i += CHUNK_BYTES) {
                    const encoded = base64(value.subarray(i, i + CHUNK_BYTES));
                    await send(transfer, 'chunk', sequence, `${sequence}\n${encoded}`);
                    sequence++;
                }
            }
            if (transfer.stopped) return;
            if (size !== -1 && total !== size) throw new Error('Incomplete Blob');
            await send(transfer, 'end', sequence, `${sequence}\n${total}`);
        } catch (_) {
            stop(transfer, 'failed', true);
        } finally {
            clearTimeout(transfer.timer);
            if (reader) reader.releaseLock();
            active = null;
        }
    }

    window.addEventListener('click', (event) => {
        if (event.defaultPrevented || event.button !== 0) return;
        const anchor = event.composedPath().find((node) => node instanceof HTMLAnchorElement);
        if (!anchor || !anchor.hasAttribute('href') || !anchor.hasAttribute('download')) return;
        const href = anchor.href;
        if (!href.startsWith('blob:')) return;
        let url;
        try { url = new URL(href); } catch (_) { return; }
        if (url.protocol !== 'blob:' || url.origin !== window.location.origin) return;
        event.preventDefault();
        if (active) return;
        let name = anchor.getAttribute('download');
        if (name.length > MAX_NAME) {
            name = name.slice(0, MAX_NAME);
            if (/[\uD800-\uDBFF]$/.test(name)) name = name.slice(0, -1);
        }
        // getRandomValues is available on both HTTP and HTTPS (unlike randomUUID).
        const words = crypto.getRandomValues(new Uint32Array(2));
        const id = Array.from(words, (word) => word.toString(16).padStart(8, '0')).join('');
        const transfer = { id, controller: new AbortController(), pending: null, stopped: false, timer: null };
        active = transfer;
        download(transfer, href, name);
    }, true);

    window.addEventListener('pagehide', () => {
        if (active) stop(active, 'cancelled', true);
    });
})();
