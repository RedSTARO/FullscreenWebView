import assert from 'node:assert/strict';
import { webcrypto } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import test from 'node:test';
import { Script } from 'node:vm';

const script = new Script(await readFile(new URL('../app/src/main/assets/device-channel.js', import.meta.url), 'utf8'));
const origin = 'https://a0b1c2d3-4e5f-4321-8123-aabbccddeeff.remotedsh.invalid';
const mux = `${origin.replace('https:', 'wss:')}/api/remote.mux`;
const tick = () => new Promise(resolve => setImmediate(resolve));
const idPattern = /^[a-f0-9]{32}$/;

// Exercise the document-start asset with real Fetch/Streams, no DSH client or network.
// Only Android's message boundary, the intercepted GET and the document are fixtures.
function page({ url = origin + '/', child = false, ack = true, globals, respond } = {}) {
    const frames = [], gets = [], navigations = [];
    const events = new Map(), timers = new Set();
    const location = new URL(url);
    location.replace = path => navigations.push(path);
    const fetch = async (input, init) => {
        gets.push({ input, init });
        return respond ? respond(input, init) : new Response(null, { status: 204 });
    };
    const reply = (id, event = 'ack', details = {}) => {
        bridge.onmessage({ data: JSON.stringify({ id, event, ...details }) });
    };
    const bridge = {
        postMessage(text) {
            assert.equal(typeof text, 'string');
            const frame = JSON.parse(text);
            assert.match(frame.id, idPattern);
            frames.push(frame);
            if (ack && ['begin', 'chunk', 'end'].includes(frame.op)) queueMicrotask(() => reply(frame.id));
        },
    };
    const window = {
        fetch, location, document: { baseURI: url }, __remoteDevice: bridge,
        addEventListener(name, listener) { events.set(name, listener); },
        setTimeout(callback) { timers.add(callback); return callback; },
        clearTimeout(callback) { timers.delete(callback); },
        URL, URLSearchParams, Request, Response, Headers, Blob, Uint8Array, TextEncoder, crypto: webcrypto, btoa,
        DOMException, Event, EventTarget, MessageEvent,
        CloseEvent: globalThis.CloseEvent ?? class extends Event {
            constructor(name, init) { super(name); Object.assign(this, init); }
        },
        WebSocket: globalThis.WebSocket ?? { CONNECTING: 0, OPEN: 1, CLOSING: 2, CLOSED: 3 },
        ...globals,
    };
    window.window = window;
    window.top = child ? {} : window;
    script.runInNewContext(window);
    return {
        window, bridge, frames, gets, navigations, events, timers, reply, original: fetch,
        ops: () => frames.map(frame => frame.op),
        body: id => Buffer.concat(frames.filter(f => f.id === id && f.op === 'chunk')
            .map(frame => Buffer.from(frame.data, 'base64'))),
    };
}

test('install only for a top-level HTTPS device with a native listener', () => {
    for (const options of [
        { child: true }, { globals: { __remoteDevice: undefined } }, { url: 'https://example.test' },
        { url: origin + '.example.test' }, { url: origin + ':3081' }, { url: 'https://xyz.remotedsh.invalid' },
        { url: origin.replace('https:', 'http:') }, { url: `blob:${origin}/item` },
    ]) {
        const { window, original, events, bridge } = page(options);
        assert.equal(window.fetch, original);
        assert.equal(window.__DSH_TRANSPORT__, undefined);
        assert.equal(window.__DSH_FILE_UPLOAD__, undefined);
        assert.equal(bridge.onmessage, undefined);
        assert.equal(events.size, 0);
    }
});

test('install pre-boot hooks without replacing existing carriers or browser WebSocket', () => {
    const fetch = () => {}, loadBundle = () => {}, createWebSocket = () => {};
    const { window } = page({ globals: {
        __DSH_TRANSPORT__: { loadBundle, createWebSocket }, __DSH_FILE_UPLOAD__: { fetch },
    } });
    assert.equal(window.__DSH_TRANSPORT__.loadBundle, loadBundle);
    assert.equal(window.__DSH_TRANSPORT__.createWebSocket, createWebSocket);
    assert.equal(window.__DSH_TRANSPORT__.fetch, window.fetch);
    assert.equal(window.__DSH_FILE_UPLOAD__.fetch, fetch);
    assert.equal(window.__DSH_TRANSPORT__.ownsHost, undefined);
    if (globalThis.WebSocket) assert.equal(window.WebSocket, globalThis.WebSocket);
});

test('GET/HEAD, Blob, other ports and other origins never use the body bridge', async () => {
    const { window, gets, frames } = page();
    for (const [input, init] of [
        ['/api/file'], ['/__logout'], ['/plugins/events'], [new Request(origin + '/api/test', { method: 'HEAD' })],
        [`blob:${origin}/object`], ['data:text/plain,test'], [`${origin}:3081/api/test`, { method: 'POST' }],
        ['https://example.test/api/test', { method: 'PUT' }], ['//example.test/__login', { method: 'POST' }],
    ]) {
        await window.fetch(input, init);
        assert.equal(gets.at(-1).input, input);
        assert.equal(gets.at(-1).init, init);
    }
    assert.deepEqual(frames, []);
});

test('reject unsupported virtual writes without sending data to Android or the network', async () => {
    const { window, frames, gets } = page();
    for (const [path, method] of [
        ['/api/test', 'OPTIONS'], ['/api/../__logout'], ['/__login?password=test'], ['/__login', 'PATCH'],
        ['/remote-web-control/control?other'], ['/remote-web-control/control', 'DELETE'],
        ['/api-other/test'], ['/__device_response/test'], ['/api/' + 'a'.repeat(16384)],
    ]) await assert.rejects(window.fetch(path, { method: method ?? 'POST' }));
    assert.deepEqual(frames, []);
    assert.deepEqual(gets, []);
});

test('RPC uses backpressured UTF-8 chunks and one original GET, preserving status and body', async () => {
    const response = new Response('未登录', { status: 401 });
    const p = page({ ack: false, respond: () => response });
    const controller = new AbortController();
    const payload = JSON.stringify({ note: '中文😀' });
    const result = p.window.__DSH_TRANSPORT__.fetch('api/$events/result?item=a%20b#fragment', {
        method: 'post', headers: { 'Content-Type': 'application/json', Cookie: 'ignored', Authorization: 'ignored' },
        body: payload, signal: controller.signal,
    });
    const { id } = p.frames[0];
    assert.deepEqual(p.frames, [{
        id, op: 'begin', method: 'POST', path: '/api/$events/result?item=a%20b',
        headers: { 'content-type': 'application/json' },
    }]);
    p.bridge.onmessage({ data: '{' });
    p.bridge.onmessage({ data: null });
    p.reply('wrong-id');
    p.reply(id, 'message');
    await tick();
    assert.deepEqual(p.ops(), ['begin']);
    p.reply(id);
    await tick();
    assert.deepEqual(p.frames[1], { id, op: 'chunk', data: Buffer.from(payload).toString('base64') });
    assert.deepEqual(p.ops(), ['begin', 'chunk']);
    p.reply(id);
    await tick();
    assert.deepEqual(p.frames[2], { id, op: 'end' });
    assert.equal(p.gets.length, 0);
    p.window.document.baseURI = 'https://example.test/';
    p.reply(id);
    assert.equal(await result, response);
    assert.equal(response.status, 401);
    assert.equal(await response.text(), '未登录');
    assert.equal(p.gets.length, 1);
    const [{ input, init }] = p.gets;
    assert.equal(input, `${origin}/__device_response/${id}`);
    assert.equal(init.method, 'GET');
    assert.equal(init.redirect, 'error');
    assert.equal(init.cache, 'no-store');
    assert.equal(init.signal, controller.signal);
    assert.equal(p.timers.size, 0);
    controller.abort();
    p.reply(id, 'error');
    assert.deepEqual(p.ops(), ['begin', 'chunk', 'end']);
});

test('Blob and one-shot upload streams use the file hook and split decoded chunks at 64 KiB', async () => {
    const bytes = Uint8Array.from({ length: 150001 }, (_, i) => i % 256);
    const stream = new ReadableStream({ start(c) { c.enqueue(bytes); c.close(); } });
    for (const body of [new Blob([bytes]), stream]) {
        const p = page();
        const path = 'api/session/uploadFileBinary?sessionId=test&name=%E5%9B%BE&mediaType=image%2Fpng';
        await p.window.__DSH_FILE_UPLOAD__.fetch(path, {
            method: 'POST', headers: { 'content-type': 'application/octet-stream' }, body,
            ...(body === stream ? { duplex: 'half' } : {}),
        });
        const { id } = p.frames[0];
        assert.equal(p.frames[0].path, '/' + path);
        assert.equal(p.frames[0].headers['content-type'], 'application/octet-stream');
        assert.equal(p.frames.at(-1).op, 'end');
        assert.ok(p.frames.length >= 5);
        for (const frame of p.frames.slice(1, -1)) {
            assert.equal(frame.op, 'chunk');
            assert.ok(Buffer.from(frame.data, 'base64').length <= 65536);
        }
        assert.deepEqual(p.body(id), Buffer.from(bytes));
    }
    assert.equal(stream.locked, false);
});

test('multipart requests and responses keep their boundary, filename and exact binary bytes', async () => {
    const form = new FormData();
    form.set('metadata', '{"ok":true}');
    form.set('part', new Blob([Uint8Array.of(0, 255, 1)]), 'test.bin');
    const p = page({ respond: () => new Response(form) });
    const response = await p.window.fetch('/api/test', { method: 'POST', body: form });
    const { id, headers } = p.frames[0];
    const request = new Response(p.body(id), { headers });
    for (const message of [request, response]) {
        assert.match(message.headers.get('content-type'), /^multipart\/form-data; boundary=/);
        const decoded = await message.formData();
        assert.equal(decoded.get('metadata'), '{"ok":true}');
        const file = decoded.get('part');
        assert.equal(file.name, 'test.bin');
        assert.deepEqual(new Uint8Array(await file.arrayBuffer()), Uint8Array.of(0, 255, 1));
    }
});

test('workspaceFiles/readBytes restores HTML bytes after WebView rewrites multipart headers', async () => {
    const html = new TextEncoder().encode('<!doctype html><meta charset="utf-8"><h1>本周报告</h1>');
    const metadata = { type: 'server-response', rpcId: 'example', result: { ok: true, value: { data: null } },
        attachments: [{ path: ['data'], codec: 'bytes', part: 'bytes-0' }] };
    const form = new FormData();
    form.set('bytes-0', new Blob([html]));
    form.set('metadata', JSON.stringify(metadata));
    const upstream = new Response(form);
    const type = upstream.headers.get('content-type');
    const bytes = await upstream.arrayBuffer();
    const duplicate = `multipart/form-data, ${type}`;
    // The DSH client would normally miss the formData branch and parse the leading -- as JSON.
    assert.notEqual(duplicate.split(';', 1)[0], 'multipart/form-data');
    await assert.rejects(new Response(bytes).json(), SyntaxError);
    for (const mime of [duplicate, 'multipart/form-data', 'application/octet-stream', null]) {
        const headers = { 'X-RemoteDSH-Multipart': type, 'Cache-Control': 'no-store' };
        if (mime) headers['Content-Type'] = mime;
        const original = new Response(bytes, { headers, status: 200 });
        const p = page({ respond: () => original });
        const response = await p.window.__DSH_TRANSPORT__.fetch('api/workspaceFiles/readBytes', {
            method: 'POST', body: '{}', headers: { 'Content-Type': 'application/json' },
        });
        assert.equal(response.body, original.body);
        assert.equal(response.headers.get('content-type'), type);
        assert.equal(response.headers.get('cache-control'), 'no-store');
        assert.equal(response.headers.has('x-remotedsh-multipart'), false);
        const parts = await response.formData();
        assert.deepEqual(JSON.parse(parts.get('metadata')), metadata);
        assert.deepEqual(new Uint8Array(await parts.get('bytes-0').arrayBuffer()), html);
    }
    const json = Response.json({ result: { ok: false } });
    const p = page({ respond: () => json });
    assert.equal(await p.window.fetch('/api/workspaceFiles/readBytes', { method: 'POST', body: '{}' }), json);
});

test('a stalled ACK holds back the next stream read; a failed read cancels native staging', async () => {
    let pulls = 0;
    const body = new ReadableStream({
        pull(controller) {
            if (++pulls === 1) controller.enqueue(Uint8Array.of(1, 2, 3));
            else controller.error(new Error('read failed'));
        },
    }, { highWaterMark: 0 });
    const p = page({ ack: false });
    const result = p.window.__DSH_FILE_UPLOAD__.fetch('api/session/uploadFileBinary', {
        method: 'POST', body, duplex: 'half',
    });
    const { id } = p.frames[0];
    p.reply(id);
    await tick();
    assert.equal(pulls, 1);
    assert.deepEqual(p.ops(), ['begin', 'chunk']);
    p.reply(id);
    await assert.rejects(result, /read failed/);
    assert.deepEqual(p.ops(), ['begin', 'chunk', 'cancel']);
    assert.equal(body.locked, false);
    assert.equal(p.timers.size, 0);
    assert.equal(p.gets.length, 0);
});

test('control, Request objects, empty DELETE, PATCH and PUT have independent transactions', async () => {
    const p = page();
    await Promise.all([
        p.window.fetch('/remote-web-control/control', {
            method: 'POST', headers: { 'Content-Type': 'application/json', 'X-DSH-Remote-Control': '1' }, body: '{}',
        }),
        p.window.fetch(new Request(origin + '/api/put', { method: 'PUT', body: 'data' })),
        p.window.fetch('/api/patch', { method: 'PATCH', body: 'edit' }),
        p.window.fetch(new URL('/api/del', origin), { method: 'DELETE' }),
    ]);
    const starts = p.frames.filter(f => f.op === 'begin');
    assert.equal(new Set(starts.map(f => f.id)).size, 4);
    assert.deepEqual(starts.map(f => f.method), ['POST', 'PUT', 'PATCH', 'DELETE']);
    assert.deepEqual(starts[0].headers, { 'content-type': 'application/json', 'x-dsh-remote-control': '1' });
    assert.deepEqual(starts.map(f => p.body(f.id).toString()), ['{}', 'data', 'edit', '']);
    assert.equal(p.gets.length, 4);
});

test('protocol errors, oversized bodies, timeouts and failed response GET all cancel exactly once', async () => {
    for (const op of ['begin', 'chunk', 'end']) {
        const p = page({ ack: false });
        const response = p.window.fetch('/api/test', { method: 'POST', body: 'test' });
        const { id } = p.frames[0];
        for (const step of ['begin', 'chunk', 'end']) {
            assert.equal(p.frames.at(-1).op, step);
            if (op === step) break;
            p.reply(id);
            await tick();
        }
        p.reply(id, 'error');
        await assert.rejects(response, /Device request failed/);
        p.reply(id);
        p.events.get('pagehide')();
        assert.deepEqual(p.frames.at(-1), { op: 'cancel', id });
        assert.equal(p.ops().filter(x => x === 'cancel').length, 1);
        assert.equal(p.gets.length, 0);
        assert.equal(p.timers.size, 0);
    }
    for (const [path, size] of [['/__login', 4097], ['/remote-web-control/control', 65537]]) {
        const p = page();
        await assert.rejects(p.window.fetch(path, { method: 'POST', body: 'a'.repeat(size) }), /too large/);
        assert.deepEqual(p.ops(), ['begin', 'cancel']);
    }
    const stale = page({ ack: false });
    const result = stale.window.fetch('/api/test', { method: 'POST' });
    for (const expire of stale.timers) expire();
    await assert.rejects(result, /timed out/);
    assert.deepEqual(stale.ops(), ['begin', 'cancel']);
    const offline = page({ respond() { throw new TypeError('offline'); } });
    await assert.rejects(offline.window.fetch('/api/test', { method: 'POST' }), /offline/);
    assert.deepEqual(offline.ops(), ['begin', 'end', 'cancel']);
});

test('abort before begin, during an ACK, while reading a stream, or while awaiting GET', async () => {
    for (const phase of ['before', 'ack', 'read', 'response']) {
        let cancelled = false;
        const p = page({ ack: phase !== 'ack', respond: () => new Promise(() => {}) });
        const controller = new AbortController();
        if (phase === 'before') controller.abort();
        const body = phase === 'read' ? new ReadableStream({ cancel() { cancelled = true; } }) : 'value';
        const result = p.window.fetch('/api/test', {
            method: 'POST', body, duplex: 'half', signal: controller.signal,
        });
        const check = assert.rejects(result, { name: 'AbortError' });
        await tick();
        controller.abort();
        await check;
        if (phase === 'before') assert.deepEqual(p.ops(), []);
        else assert.deepEqual(p.frames.at(-1), { id: p.frames[0].id, op: 'cancel' });
        if (phase === 'read') {
            assert.equal(cancelled, true);
            assert.equal(body.locked, false);
        }
        assert.equal(p.gets.length, phase === 'response' ? 1 : 0);
        assert.equal(p.timers.size, 0);
    }
});

test('the socket factory accepts only the peer mux and sends no URL', () => {
    const p = page();
    const open = p.window.__DSH_TRANSPORT__.createWebSocket;
    for (const url of [
        mux + '?query', mux + '#fragment', mux + '/', mux.replace('wss:', 'ws:'),
        mux.replace('wss://', 'wss://user@'), mux.replace('.invalid/', '.invalid:3081/'),
        mux.replace('a0b1c2d3', 'b0b1c2d3'), mux.replace('.mux', '.test'), '/api/remote.mux',
    ]) assert.throws(() => open(url), { name: 'SecurityError' });
    assert.deepEqual(p.ops(), []);
    const socket = open(mux);
    const { id } = p.frames[0];
    assert.deepEqual(p.frames, [{ op: 'open', id }]);
    assert.equal(socket.readyState, 0);
    assert.throws(() => socket.send('before open'), { name: 'InvalidStateError' });
    const events = [];
    const removed = () => events.push('removed');
    socket.addEventListener('message', removed);
    socket.removeEventListener('message', removed);
    socket.addEventListener('open', () => events.push('open'), { once: true });
    socket.addEventListener('message', e => events.push(e.data));
    socket.addEventListener('close', e => events.push([e.code, e.reason, e.wasClean]));
    p.reply(id, 'open');
    p.reply(id, 'open');
    assert.equal(socket.readyState, 1);
    assert.throws(() => socket.send(new Uint8Array()), /requires text/);
    socket.send('文本');
    assert.deepEqual(p.frames[1], { id, op: 'send', data: '文本' });
    p.reply(id, 'message', { data: 'reply' });
    assert.throws(() => socket.close(1006), { name: 'InvalidAccessError' });
    assert.throws(() => socket.close(3000, '长'.repeat(42)), { name: 'SyntaxError' });
    socket.close(4000, 'reconnect requested');
    assert.equal(socket.readyState, 2);
    assert.deepEqual(p.frames[2], { id, op: 'close', code: 4000, reason: 'reconnect requested' });
    socket.close();
    p.reply(id, 'message', { data: 'late' });
    p.reply(id, 'close', { code: 4000, reason: 'restart', clean: true });
    p.reply(id, 'error');
    assert.equal(socket.readyState, 3);
    assert.deepEqual(events, ['open', 'reply', [4000, 'restart', true]]);
    assert.deepEqual(p.ops(), ['open', 'send', 'close']);
    assert.equal(p.timers.size, 0);
});

for (const size of [8_628_371, 17 * 1024 * 1024 + 1]) test(`session switch: ${size} characters arrive as exactly one intact mux item`, () => {
    const p = page();
    const socket = p.window.__DSH_TRANSPORT__.createWebSocket(mux);
    const other = p.window.__DSH_TRANSPORT__.createWebSocket(mux);
    const [{ id }, { id: another }] = p.frames;
    const received = [], parallel = [];
    socket.addEventListener('message', e => received.push(e.data));
    other.addEventListener('message', e => parallel.push(e.data));
    p.reply(id, 'open');
    p.reply(another, 'open');
    const start = '{"type":"item","streamId":"history","value":"';
    const message = start + 'a'.repeat(65535 - start.length) + '🌍' + '中'.repeat(size - 65537 - 2) + '"}';
    assert.equal(message.length, size);
    let offset = 0;
    while (message.length - offset > 65536) {
        const end = offset === 0 ? 65535 : offset + 65536;
        p.reply(id, 'message-part', { data: message.slice(offset, end) });
        if (offset === 0) p.reply(another, 'message', { data: 'independent' });
        offset = end;
    }
    assert.equal(received.length, 0);
    assert.deepEqual(parallel, ['independent']);
    p.reply(id, 'message', { data: message.slice(offset) });
    p.reply(id, 'message', { data: 'next' });
    assert.equal(received.length, 2);
    assert.ok(received[0] === message);
    assert.equal(received[1], 'next');
    assert.equal(socket.readyState, 1);
    assert.deepEqual(p.ops(), ['open', 'open']);
    p.reply(id, 'message-part', { data: 'discard-on-close' });
    p.reply(id, 'close', { code: 1000 });
    p.reply(id, 'message', { data: 'late' });
    assert.equal(received.length, 2);
});

test('large WebSocket sends wait for each part and do not let a later message overtake them', () => {
    const p = page();
    const socket = p.window.__DSH_TRANSPORT__.createWebSocket(mux);
    const { id } = p.frames[0];
    p.reply(id, 'open');
    const text = 'a'.repeat(65535) + '🌍' + '中'.repeat(17 * 1024 * 1024);
    socket.send(text);
    socket.send('next');
    assert.deepEqual(p.ops(), ['open', 'send-part']);
    const chunks = [];
    for (let i = 1; i <= 300; i++) {
        assert.equal(p.frames.length, i + 1);
        const frame = p.frames[i];
        assert.equal(frame.id, id);
        assert.equal(frame.op, 'send-part');
        assert.ok(frame.data.length <= 65536 && frame.data.length > 0);
        assert.doesNotMatch(frame.data, /[\uD800-\uDBFF]$/u);
        chunks.push(frame.data);
        p.reply(id, 'sent');
        if (frame.last) break;
    }
    assert.ok(chunks.length > 257);
    assert.ok(chunks.join('') === text);
    assert.deepEqual(p.frames.at(-1), { op: 'send', id, data: 'next' });
    assert.equal(socket.readyState, 1);
    socket.send('x'.repeat(65537));
    socket.send('never replay');
    socket.close();
    p.reply(id, 'sent');
    p.reply(id, 'close', { code: 1000 });
    assert.equal(p.frames.at(-1).op, 'close');
    assert.equal(p.timers.size, 0);
});

test('native socket failure, cancellation while connecting and pagehide release all active handles', async () => {
    const p = page({ ack: false });
    const open = p.window.__DSH_TRANSPORT__.createWebSocket;
    const failed = open(mux), connecting = open(mux), live = open(mux);
    const events = [];
    failed.addEventListener('error', () => events.push('error'));
    failed.addEventListener('close', event => events.push(event.code));
    p.reply(p.frames[0].id, 'error');
    p.reply(p.frames[0].id, 'close', { code: 1006, clean: false });
    assert.deepEqual(events, ['error', 1006]);
    connecting.close();
    p.reply(p.frames[1].id, 'open');
    assert.equal(connecting.readyState, 2);
    p.reply(p.frames[2].id, 'open');
    const result = p.window.fetch('/api/call', { method: 'POST' });
    p.events.get('pagehide')();
    await assert.rejects(result, { name: 'AbortError' });
    assert.equal(live.readyState, 3);
    assert.equal(connecting.readyState, 3);
    assert.equal(p.timers.size, 0);
    assert.deepEqual(p.ops(), ['open', 'open', 'open', 'close', 'begin', 'close', 'cancel']);
    assert.deepEqual(p.frames[5], { id: p.frames[2].id, op: 'close', code: 1000, reason: '' });
});

test('lost native socket bridge still produces a terminal close event', () => {
    const p = page();
    const socket = p.window.__DSH_TRANSPORT__.createWebSocket(mux);
    const closed = [];
    socket.addEventListener('close', e => closed.push([e.code, e.wasClean]));
    socket.close();
    for (const expire of p.timers) expire();
    p.reply(p.frames[0].id, 'close', { code: 1000, clean: true });
    assert.equal(socket.readyState, 3);
    assert.deepEqual(closed, [[1006, false]]);
    assert.equal(p.timers.size, 0);
});

test('gateway form sends just the encoded password, shows inline failures and navigates only on 204', async () => {
    let status = 401;
    const p = page({ url: origin + '/__login', respond: () => new Response(null, { status }) });
    const password = '测试 +&=🔐';
    const field = {
        type: 'password', value: password, focus() {},
        setAttribute(key, value) { this[key] = value; }, removeAttribute(key) { delete this[key]; },
    };
    const button = { disabled: false };
    let problem;
    p.window.document.createElement = () => ({ setAttribute(key, value) { this[key] = value; } });
    p.window.HTMLFormElement = class {};
    const form = Object.assign(new p.window.HTMLFormElement(), {
        action: 'https://example.test/__login', method: 'post',
        elements: { namedItem(name) { assert.equal(name, 'password'); return field; } },
        querySelector(selector) { return selector === '#problem' ? problem : button; },
        insertBefore(node) { problem = node; },
    });
    let prevented = false;
    const submit = () => p.events.get('submit')({ target: form, preventDefault() { prevented = true; } });
    await submit();
    assert.equal(prevented, false);
    assert.deepEqual(p.frames, []);
    form.action = origin + '/__login';
    await Promise.all([submit(), submit()]);
    assert.equal(prevented, true);
    assert.deepEqual(p.ops(), ['begin', 'chunk', 'end']);
    const begin = p.frames[0];
    assert.equal(begin.path, '/__login');
    assert.equal(begin.method, 'POST');
    assert.match(begin.headers['content-type'], /^application\/x-www-form-urlencoded/);
    assert.equal(p.body(begin.id).toString(), new URLSearchParams({ password }).toString());
    assert.equal(problem.role, 'alert');
    assert.match(problem.textContent, /口令错误/);
    assert.equal(field.value, '');
    assert.equal(field['aria-invalid'], 'true');
    assert.equal(button.disabled, false);
    for (const [failure, hint] of [[598, /证书/], [599, /网络/], [413, /过长/], [200, /无法登录/]]) {
        status = failure;
        field.value = password;
        await submit();
        assert.match(problem.textContent, hint);
        assert.equal(problem.hidden, false);
    }
    assert.deepEqual(p.navigations, []);
    status = 204;
    await submit();
    assert.deepEqual(p.navigations, ['/']);
    assert.equal(problem.hidden, true);
});
