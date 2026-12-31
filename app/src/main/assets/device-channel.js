(() => {
    'use strict';
    // DeviceChannel installs both this script and the listener for one exact origin.
    const origin = window.location.origin;
    const bridge = window.__remoteDevice;
    if (window !== window.top || window.location.protocol !== 'https:'
            || !/^https:\/\/[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}\.remotedsh\.invalid$/.test(origin)
            || !bridge || typeof bridge.postMessage !== 'function') return;

    const nativeFetch = window.fetch.bind(window);
    const muxOrigin = `wss://${window.location.host}`;
    const muxUrl = `${muxOrigin}/api/remote.mux`;
    const CHUNK_BYTES = 64 * 1024;
    const SOCKET_PART = 64 * 1024; // UTF-16 code units per bridge transfer, not per WebSocket message.
    const MAX_BYTES = 256 * 1024 * 1024;
    const LOGIN = '/__login';
    const CONTROL = '/remote-web-control/control';
    const active = new Map();

    function newId() {
        const words = crypto.getRandomValues(new Uint32Array(4));
        return Array.from(words, word => word.toString(16).padStart(8, '0')).join('');
    }

    function post(frame) {
        bridge.postMessage(JSON.stringify(frame));
    }

    bridge.onmessage = ({ data }) => {
        if (typeof data !== 'string') return;
        let frame;
        try { frame = JSON.parse(data); } catch (_) { return; }
        active.get(frame?.id)?.receive(frame);
    };

    window.addEventListener('pagehide', () => {
        for (const item of Array.from(active.values())) item.stop();
    });

    function base64(bytes) {
        let binary = '';
        // Stay well below WebView's argument-count limit.
        for (let i = 0; i < bytes.length; i += 8192) {
            binary += String.fromCharCode.apply(null, bytes.subarray(i, i + 8192));
        }
        return btoa(binary);
    }

    // The native WebView carrier can flatten the MIME type and discard its
    // boundary. DSH needs exactly one Content-Type for its formData() decoder.
    // Reuse the body stream unchanged: file bytes are never decoded as text.
    function restoreMultipart(response) {
        const type = response.headers.get('x-remotedsh-multipart');
        if (!type || !response.body || !/^multipart\/form-data\s*;/i.test(type)) return response;
        const headers = new Headers(response.headers);
        headers.delete('x-remotedsh-multipart');
        headers.set('content-type', type);
        return new Response(response.body, { status: response.status, statusText: response.statusText, headers });
    }

    async function deviceFetch(input, init) {
        const isRequest = input instanceof Request;
        const url = new URL(isRequest ? input.url : input, document.baseURI);
        const method = String(init?.method ?? (isRequest ? input.method : 'GET')).toUpperCase();
        // WebView handles ordinary reads, EventSource, Blob downloads and other origins.
        if (method === 'GET' || method === 'HEAD' || url.protocol !== 'https:' || url.origin !== origin) {
            return nativeFetch(input, init);
        }
        const path = url.pathname + url.search;
        const special = method === 'POST' && (path === LOGIN || path === CONTROL);
        if (path.length > 16384 || !['POST', 'PUT', 'PATCH', 'DELETE'].includes(method)
                || (!special && !url.pathname.startsWith('/api/'))) {
            throw new TypeError('Unsupported device request');
        }
        const limit = path === LOGIN ? 4096 : path === CONTROL ? 64 * 1024 : MAX_BYTES;
        const blob = init?.body instanceof Blob ? init.body : null;
        if (blob && blob.size > limit) throw new RangeError('Device request too large');
        const request = new Request(isRequest ? input : url, init);
        const signal = init?.signal ?? request.signal;
        const abortError = () => new DOMException('Request cancelled', 'AbortError');
        if (signal.aborted) {
            request.body?.cancel().catch(() => {});
            throw signal.reason ?? abortError();
        }
        const headers = {};
        for (const name of ['content-type', 'accept', 'x-dsh-remote-control']) {
            if (request.headers.has(name)) headers[name] = request.headers.get(name);
        }

        const id = newId();
        const body = request.body ?? blob?.stream?.();
        const reader = body?.getReader();
        let pending, timer, failure;
        let size = 0;

        function stop(error = abortError()) {
            if (failure) return;
            failure = { error };
            pending?.reject(error);
            reader?.cancel().catch(() => {});
            try { post({ op: 'cancel', id }); } catch (_) { /* WebView is gone. */ }
        }
        const abort = () => stop(signal.reason ?? abortError());
        function receive(frame) {
            if (frame.event === 'error') stop(new TypeError('Device request failed'));
            if (frame.event === 'ack') pending?.resolve?.();
        }

        // At most one unacknowledged message per id. Never buffer a whole file in JS.
        async function exchange(frame) {
            if (failure) throw failure.error;
            clearTimeout(timer);
            timer = setTimeout(() => stop(new TypeError('Device upload timed out')), 45000);
            await new Promise((resolve, reject) => {
                pending = { resolve, reject };
                post({ id, ...frame });
            });
            pending = undefined;
            if (failure) throw failure.error;
        }

        async function write(bytes) {
            if (!(bytes instanceof Uint8Array)) throw new TypeError('Expected a byte stream');
            size += bytes.byteLength;
            if (size > limit) throw new RangeError('Device request too large');
            for (let i = 0; i < bytes.length; i += CHUNK_BYTES) {
                await exchange({ op: 'chunk', data: base64(bytes.subarray(i, i + CHUNK_BYTES)) });
            }
        }

        active.set(id, { receive, stop });
        signal.addEventListener('abort', abort, { once: true });
        try {
            await exchange({ op: 'begin', method, path, headers });
            if (reader) {
                for (;;) {
                    const { done, value } = await reader.read();
                    if (done) break;
                    await write(value);
                }
            } else if (request.body === undefined) {
                // Older WebViews lack Request.body but still expose arrayBuffer().
                await write(new Uint8Array(await request.arrayBuffer()));
            }
            await exchange({ op: 'end' });
            if (failure) throw failure.error;
            clearTimeout(timer);
            // Use an absolute URL: a page's <base> must never redirect the response id.
            // WebView returns the actual status, headers and streaming response body.
            const response = await new Promise((resolve, reject) => {
                pending = { reject };
                nativeFetch(`${origin}/__device_response/${id}`, {
                    method: 'GET', cache: 'no-store', redirect: 'error', signal,
                }).then(resolve, reject);
            });
            return restoreMultipart(response);
        } catch (error) {
            stop(error);
            throw error;
        } finally {
            clearTimeout(timer);
            active.delete(id);
            signal.removeEventListener('abort', abort);
            reader?.releaseLock();
        }
    }

    // DSH's ConnectionWebSocket factory takes a fully resolved URL. The native
    // side always connects to the one fixed mux endpoint, never a supplied URL.
    function createWebSocket(url) {
        if (url !== muxUrl) throw new DOMException('Unsupported device socket', 'SecurityError');
        const id = newId();
        const socket = new EventTarget();
        const { CONNECTING, OPEN, CLOSING, CLOSED } = WebSocket;
        let state = CONNECTING;
        let timer;
        // Native callbacks for one socket are ordered. Never share partial
        // messages across sockets or deliver a partial frame to the DSH mux.
        const parts = [];
        const outgoing = [];
        let offset = 0, waitingPart = false;
        Object.defineProperties(socket, { url: { value: url }, readyState: { get: () => state } });

        function finish({ code = 1006, reason = '', clean = false } = {}) {
            if (state === CLOSED) return;
            state = CLOSED;
            parts.length = 0;
            outgoing.length = 0;
            clearTimeout(timer);
            active.delete(id);
            socket.dispatchEvent(new CloseEvent('close', { code, reason, wasClean: clean }));
        }
        function closing() {
            if (state >= CLOSING) return;
            state = CLOSING;
            parts.length = 0;
            outgoing.length = 0;
            // Normally native sends close, including after an error.
            timer = setTimeout(finish, 10000);
        }
        function receive(frame) {
            if (frame.event === 'open' && state === CONNECTING) {
                state = OPEN;
                socket.dispatchEvent(new Event('open'));
            } else if (frame.event === 'sent' && waitingPart && state === OPEN) {
                waitingPart = false;
                flush();
            } else if ((frame.event === 'message-part' || frame.event === 'message') && state === OPEN) {
                if (typeof frame.data !== 'string' || (frame.event === 'message-part' && !frame.data.length)) {
                    socket.close(4002, 'Invalid downlink');
                    return;
                }
                if (frame.event === 'message-part') {
                    parts.push(frame.data);
                    return;
                }
                let data = frame.data;
                if (parts.length) {
                    parts.push(data);
                    data = parts.join('');
                    parts.length = 0;
                }
                socket.dispatchEvent(new MessageEvent('message', { data, origin: muxOrigin }));
            } else if (frame.event === 'error') {
                closing();
                socket.dispatchEvent(new Event('error'));
            } else if (frame.event === 'close') {
                finish(frame);
            }
        }
        // Keep later sends behind a fragmented message. Acknowledgements pace
        // the native worker and OkHttp queues without capping the total size.
        function flush() {
            try {
                while (state === OPEN && outgoing.length && !waitingPart) {
                    const text = outgoing[0];
                    if (text.length <= SOCKET_PART) {
                        post({ op: 'send', id, data: outgoing.shift() });
                        continue;
                    }
                    let end = Math.min(offset + SOCKET_PART, text.length);
                    if (end < text.length && /[\uD800-\uDBFF]/.test(text[end - 1])) end--;
                    const last = end === text.length;
                    const data = text.slice(offset, end);
                    if (last) outgoing.shift();
                    offset = last ? 0 : end;
                    waitingPart = true;
                    post({ op: 'send-part', id, data, last });
                }
            } catch (_) {
                receive({ event: 'error' });
                try { post({ op: 'close', id, code: 4002, reason: '' }); } catch (_) { /* Gone. */ }
                finish();
            }
        }
        socket.send = data => {
            if (state === CONNECTING) throw new DOMException('Not connected', 'InvalidStateError');
            if (state !== OPEN) return;
            if (typeof data !== 'string') throw new TypeError('Device socket requires text');
            outgoing.push(data);
            flush();
        };
        socket.close = (code = 1000, reason = '') => {
            if (state >= CLOSING) return;
            if (!Number.isInteger(code) || (code !== 1000 && (code < 3000 || code > 4999))) {
                throw new DOMException('Invalid close code', 'InvalidAccessError');
            }
            reason = String(reason);
            if (new TextEncoder().encode(reason).byteLength > 123) {
                throw new DOMException('Close reason too long', 'SyntaxError');
            }
            closing();
            try { post({ op: 'close', id, code, reason }); }
            catch (_) { finish(); }
        };
        active.set(id, { receive, stop() { socket.close(); finish(); } });
        try { post({ op: 'open', id }); }
        catch (error) { active.delete(id); throw error; }
        return socket;
    }

    // Connection handles JSON RPC and the mux. FileUpload has a separate hook;
    // without it the dedicated upload Worker cannot see the document bridge.
    window.__DSH_TRANSPORT__ = { fetch: deviceFetch, createWebSocket, ...window.__DSH_TRANSPORT__ };
    window.__DSH_FILE_UPLOAD__ = { fetch: deviceFetch, ...window.__DSH_FILE_UPLOAD__ };
    window.fetch = deviceFetch; // The remote-control plugin calls fetch directly.

    // The gateway serves its regular HTML form. Never put the password in a URL,
    // copy hidden fields, parse returned HTML or expose the native session cookie.
    window.addEventListener('submit', async event => {
        const form = event.target;
        if (event.defaultPrevented || !(form instanceof HTMLFormElement)
                || form.method !== 'post' || form.action !== origin + LOGIN) return;
        event.preventDefault();
        const field = form.elements.namedItem('password');
        const button = form.querySelector('button[type="submit"]');
        if (!field || field.type !== 'password' || !button || button.disabled) return;
        button.disabled = true;
        let problem = form.querySelector('#problem');
        if (problem) problem.hidden = true;
        field.removeAttribute('aria-invalid');
        let status;
        try {
            const response = await deviceFetch(origin + LOGIN, {
                method: 'POST', body: new URLSearchParams({ password: field.value }),
            });
            status = response.status;
            if (status === 204) {
                window.location.replace('/');
                return;
            }
            response.body?.cancel().catch(() => {});
        } catch (error) {
            if (error.name === 'AbortError') return;
            if (error instanceof RangeError) status = 413;
        } finally {
            button.disabled = false;
        }
        if (!problem) {
            problem = document.createElement('span');
            problem.id = 'problem';
            problem.className = 'err';
            problem.setAttribute('role', 'alert');
            form.insertBefore(problem, button);
        }
        problem.hidden = false;
        problem.textContent = status === 401 ? '口令错误，请核对主机设置的远程访问口令。'
                : status === 413 ? '口令过长，请缩短后重试。'
                : status === 598 ? '无法验证主机证书，请核对设备地址和已导入的证书。'
                : '无法登录，请检查网络和主机连接后重试。';
        field.setAttribute('aria-describedby', problem.id);
        if (status === 401 || status === 413) field.setAttribute('aria-invalid', 'true');
        if (status === 401) field.value = '';
        field.focus();
    }, true);
})();
