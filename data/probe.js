/* probe.js - injected by warbrowse into every frame at document start.
 *
 * Records which scripts call fingerprinting-relevant APIs, write cookies
 * from JavaScript, use web storage, and send data in beacons or request
 * bodies. Reports go to the browser UI as console messages that start
 * with "__warbrowse__" (QtWebEngine hands every frame's console output to
 * the application; the original console.debug is captured here, before
 * page scripts can replace it). Every wrapper calls the original API
 * unchanged, so pages behave as they normally would. */
(function () {
    'use strict';
    if (window.__warbrowseProbe) return;
    Object.defineProperty(window, '__warbrowseProbe', { value: true });

    const consoleDebug = console.debug;
    const consoleObj = console;
    const post = function (text) { consoleDebug.call(consoleObj, '__warbrowse__' + text); };
    const stringify = JSON.stringify;
    const setTimeoutOrig = window.setTimeout.bind(window);
    const frameUrl = String(location.href).slice(0, 500);
    /* Page-load number filled in by warbrowse; reports from a page that is
     * being replaced carry the old number and are ignored. */
    const pageGen = __WARBROWSE_PAGE__;
    const frameOrigin = String(location.origin);
    const MAX_VALUE = 512;

    /* ---- reporting ---- */

    const queue = [];
    const fpCounts = new Map();   // "api\u0000script" -> {api, cat, script, n, sent}
    let timer = 0;

    function flush() {
        timer = 0;
        const events = queue.splice(0);
        for (const e of fpCounts.values()) {
            if (e.n !== e.sent) {
                events.push({ t: 'fp', api: e.api, cat: e.cat, script: e.script, n: e.n });
                e.sent = e.n;
            }
        }
        if (!events.length) return;
        try {
            post(stringify({ gen: pageGen, frame: frameUrl, origin: frameOrigin, top: window === window.top,
                            events: events }));
        } catch (err) { /* page tore down the handler */ }
    }

    function schedule() {
        if (!timer) timer = setTimeoutOrig(flush, 400);
    }

    function send(event) {
        queue.push(event);
        schedule();
    }

    /* URL of the script that called into the API: the first stack frame
     * with an http(s) URL. Inline scripts report the document URL.
     * Chromium frames look like "    at fn (https://x/a.js:1:2)" or
     * "    at https://x/a.js:1:2"; WebKit/Gecko ones like "fn@https://x/a.js:1:2". */
    function caller() {
        let stack = '';
        const limit = Error.stackTraceLimit;
        try {
            Error.stackTraceLimit = 30;
            stack = String(new Error().stack || '');
        } catch (err) {
            return '';
        } finally {
            Error.stackTraceLimit = limit;
        }
        const lines = stack.split('\n');
        for (let i = 0; i < lines.length; i++) {
            let l = lines[i].trim();
            if (l.startsWith('at ')) {
                l = l.slice(3);
                const open = l.lastIndexOf('(');
                if (open >= 0 && l.endsWith(')')) l = l.slice(open + 1, -1);
            } else {
                const at = l.lastIndexOf('@');
                if (at >= 0) l = l.slice(at + 1);
            }
            const m = /^(https?:\/\/.*?)(?::\d+){1,2}\s*$/.exec(l.trim());
            if (m) return m[1].slice(0, 500);
        }
        return '';
    }

    function record(cat, api) {
        const script = caller();
        const key = api + '\u0000' + script;
        let e = fpCounts.get(key);
        if (!e) {
            e = { api: api, cat: cat, script: script, n: 0, sent: 0 };
            fpCounts.set(key, e);
        }
        e.n++;
        schedule();
    }

    /* ---- wrapping helpers (wrappers look native to toString) ---- */

    const originals = new WeakMap();
    const fnToString = Function.prototype.toString;
    const toStringWrapper = function toString() {
        return fnToString.call(originals.get(this) || this);
    };
    originals.set(toStringWrapper, fnToString);
    try {
        Object.defineProperty(Function.prototype, 'toString', {
            value: toStringWrapper, writable: true, configurable: true, enumerable: false
        });
    } catch (err) { /* keep going without stealth */ }

    function wrapMethod(proto, name, cat, label, test) {
        if (!proto) return;
        const d = Object.getOwnPropertyDescriptor(proto, name);
        if (!d || typeof d.value !== 'function') return;
        const orig = d.value;
        const wrapper = function () {
            try {
                if (!test || test.apply(this, arguments)) record(cat, label);
            } catch (err) { /* never break the page */ }
            return orig.apply(this, arguments);
        };
        originals.set(wrapper, orig);
        try { Object.defineProperty(proto, name, Object.assign({}, d, { value: wrapper })); } catch (err) { }
    }

    function wrapGetter(proto, name, cat, label) {
        if (!proto) return;
        const d = Object.getOwnPropertyDescriptor(proto, name);
        if (!d || typeof d.get !== 'function') return;
        const orig = d.get;
        const wrapper = function () {
            try { record(cat, label); } catch (err) { }
            return orig.call(this);
        };
        originals.set(wrapper, orig);
        try { Object.defineProperty(proto, name, Object.assign({}, d, { get: wrapper })); } catch (err) { }
    }

    function wrapConstructor(name, cat) {
        const orig = window[name];
        if (typeof orig !== 'function') return;
        const proxy = new Proxy(orig, {
            construct: function (target, args, newTarget) {
                try { record(cat, 'new ' + name); } catch (err) { }
                return Reflect.construct(target, args, newTarget);
            }
        });
        try { Object.defineProperty(window, name, { value: proxy, writable: true, configurable: true }); } catch (err) { }
    }

    /* ---- fingerprinting surfaces ---- */

    const canvas = window.HTMLCanvasElement && HTMLCanvasElement.prototype;
    wrapMethod(canvas, 'toDataURL', 'Canvas', 'canvas.toDataURL');
    wrapMethod(canvas, 'toBlob', 'Canvas', 'canvas.toBlob');
    const ctx2d = window.CanvasRenderingContext2D && CanvasRenderingContext2D.prototype;
    wrapMethod(ctx2d, 'getImageData', 'Canvas', 'canvas.getImageData');
    wrapMethod(ctx2d, 'isPointInPath', 'Canvas', 'canvas.isPointInPath');
    wrapMethod(ctx2d, 'measureText', 'Fonts', 'canvas.measureText');

    const UNMASKED_VENDOR = 0x9245, UNMASKED_RENDERER = 0x9246;
    [window.WebGLRenderingContext, window.WebGL2RenderingContext].forEach(function (C) {
        if (!C) return;
        const p = C.prototype;
        wrapMethod(p, 'getParameter', 'WebGL', 'webgl.getParameter(UNMASKED_*)', function (param) {
            return param === UNMASKED_VENDOR || param === UNMASKED_RENDERER;
        });
        wrapMethod(p, 'getExtension', 'WebGL', 'webgl.getExtension(debug_renderer_info)', function (n) {
            return n === 'WEBGL_debug_renderer_info';
        });
        wrapMethod(p, 'getSupportedExtensions', 'WebGL', 'webgl.getSupportedExtensions');
        wrapMethod(p, 'getShaderPrecisionFormat', 'WebGL', 'webgl.getShaderPrecisionFormat');
        wrapMethod(p, 'readPixels', 'WebGL', 'webgl.readPixels');
    });

    wrapConstructor('OfflineAudioContext', 'Audio');
    wrapConstructor('webkitOfflineAudioContext', 'Audio');
    wrapMethod(window.AudioBuffer && AudioBuffer.prototype, 'getChannelData', 'Audio', 'AudioBuffer.getChannelData');
    wrapMethod(window.AnalyserNode && AnalyserNode.prototype, 'getFloatFrequencyData', 'Audio',
               'AnalyserNode.getFloatFrequencyData');
    const baseAudio = (window.BaseAudioContext || window.AudioContext || {}).prototype;
    wrapMethod(baseAudio, 'createDynamicsCompressor', 'Audio', 'audio.createDynamicsCompressor');

    wrapMethod(window.FontFaceSet && FontFaceSet.prototype, 'check', 'Fonts', 'document.fonts.check');

    wrapConstructor('RTCPeerConnection', 'WebRTC');
    wrapConstructor('webkitRTCPeerConnection', 'WebRTC');

    const nav = window.Navigator && Navigator.prototype;
    ['hardwareConcurrency', 'deviceMemory', 'plugins', 'mimeTypes', 'languages', 'platform',
     'maxTouchPoints', 'webdriver', 'doNotTrack', 'connection', 'cpuClass', 'oscpu'].forEach(function (p) {
        wrapGetter(nav, p, 'Navigator', 'navigator.' + p);
    });
    wrapMethod(nav, 'getBattery', 'Battery', 'navigator.getBattery');
    wrapMethod(window.MediaDevices && MediaDevices.prototype, 'enumerateDevices', 'Media devices',
               'mediaDevices.enumerateDevices');
    wrapMethod(window.Permissions && Permissions.prototype, 'query', 'Permissions', 'permissions.query');
    wrapMethod(window.SpeechSynthesis && SpeechSynthesis.prototype, 'getVoices', 'Speech', 'speechSynthesis.getVoices');

    const scr = window.Screen && Screen.prototype;
    ['width', 'height', 'availWidth', 'availHeight', 'colorDepth', 'pixelDepth'].forEach(function (p) {
        wrapGetter(scr, p, 'Screen', 'screen.' + p);
    });

    /* ---- cookies written from JavaScript ---- */

    const cookieDesc = Object.getOwnPropertyDescriptor(Document.prototype, 'cookie');
    if (cookieDesc && cookieDesc.set) {
        const origSet = cookieDesc.set;
        const setter = function (v) {
            try {
                const s = String(v);
                const eq = s.indexOf('=');
                const semi = s.indexOf(';');
                const name = (eq > 0 ? s.slice(0, eq) : s).trim();
                send({ t: 'cookie', name: name.slice(0, 200),
                       value: (eq > 0 ? s.slice(eq + 1, semi > eq ? semi : undefined) : '').slice(0, MAX_VALUE),
                       attrs: semi > 0 ? s.slice(semi + 1, semi + 300) : '', script: caller() });
            } catch (err) { }
            return origSet.call(this, v);
        };
        originals.set(setter, origSet);
        try { Object.defineProperty(Document.prototype, 'cookie', Object.assign({}, cookieDesc, { set: setter })); } catch (err) { }
    }

    /* ---- web storage ---- */

    const storageProto = window.Storage && Storage.prototype;
    function storageKind(s) {
        try {
            if (s === window.localStorage) return 'localStorage';
            if (s === window.sessionStorage) return 'sessionStorage';
        } catch (err) { /* storage access denied */ }
        return 'storage';
    }
    if (storageProto) {
        const origSetItem = storageProto.setItem;
        const setItem = function (k, v) {
            try {
                send({ t: 'storage', kind: storageKind(this), key: String(k).slice(0, 200),
                       value: String(v).slice(0, MAX_VALUE), size: String(v).length, script: caller() });
            } catch (err) { }
            return origSetItem.apply(this, arguments);
        };
        originals.set(setItem, origSetItem);
        try { Object.defineProperty(storageProto, 'setItem', { value: setItem, writable: true, configurable: true }); } catch (err) { }
    }
    const idb = window.IDBFactory && IDBFactory.prototype;
    if (idb && idb.open) {
        const origOpen = idb.open;
        const open = function (name) {
            try { send({ t: 'storage', kind: 'IndexedDB', key: String(name).slice(0, 200), value: '', size: 0, script: caller() }); } catch (err) { }
            return origOpen.apply(this, arguments);
        };
        originals.set(open, origOpen);
        try { Object.defineProperty(idb, 'open', { value: open, writable: true, configurable: true }); } catch (err) { }
    }

    /* Snapshot storage contents too: catches direct property writes
     * (localStorage.foo = ...) that bypass setItem. */
    function snapshot() {
        ['localStorage', 'sessionStorage'].forEach(function (kind) {
            let s;
            try { s = window[kind]; } catch (err) { return; }
            if (!s) return;
            const items = [];
            try {
                for (let i = 0; i < s.length && i < 200; i++) {
                    const k = s.key(i);
                    const v = String(s.getItem(k));
                    items.push([String(k).slice(0, 200), v.slice(0, MAX_VALUE), v.length]);
                }
            } catch (err) { return; }
            if (items.length) send({ t: 'snapshot', kind: kind, items: items });
        });
    }
    setTimeoutOrig(snapshot, 2000);
    setTimeoutOrig(snapshot, 8000);
    setTimeoutOrig(snapshot, 20000);
    window.addEventListener('pagehide', function () { snapshot(); flush(); }, true);

    /* ---- request bodies (identifier leakage in POSTs and beacons) ---- */

    function bodyText(body) {
        if (typeof body === 'string') return body;
        if (body instanceof URLSearchParams) return body.toString();
        if (window.FormData && body instanceof FormData) {
            try { return new URLSearchParams(body).toString(); } catch (err) { return ''; }
        }
        return '';
    }

    function sendBody(via, url, body) {
        const text = bodyText(body);
        if (!text) return;
        let abs = '';
        try { abs = new URL(String(url), location.href).href; } catch (err) { return; }
        send({ t: 'body', via: via, url: abs.slice(0, 2000), body: text.slice(0, 8192), script: caller() });
    }

    if (nav && nav.sendBeacon) {
        const origBeacon = nav.sendBeacon;
        const beacon = function (url, data) {
            try { sendBody('beacon', url, data); } catch (err) { }
            return origBeacon.apply(this, arguments);
        };
        originals.set(beacon, origBeacon);
        try { Object.defineProperty(nav, 'sendBeacon', { value: beacon, writable: true, configurable: true }); } catch (err) { }
    }

    if (window.fetch) {
        const origFetch = window.fetch;
        const fetchWrapper = function (input, init) {
            try {
                if (init && init.body) sendBody('fetch', typeof input === 'string' ? input : (input && input.url), init.body);
            } catch (err) { }
            return origFetch.apply(this, arguments);
        };
        originals.set(fetchWrapper, origFetch);
        try { Object.defineProperty(window, 'fetch', { value: fetchWrapper, writable: true, configurable: true }); } catch (err) { }
    }

    const xhr = window.XMLHttpRequest && XMLHttpRequest.prototype;
    if (xhr) {
        const urls = new WeakMap();
        const origOpenX = xhr.open, origSend = xhr.send;
        const openX = function (method, url) {
            try { urls.set(this, url); } catch (err) { }
            return origOpenX.apply(this, arguments);
        };
        const sendX = function (body) {
            try { if (body) sendBody('xhr', urls.get(this), body); } catch (err) { }
            return origSend.apply(this, arguments);
        };
        originals.set(openX, origOpenX);
        originals.set(sendX, origSend);
        try {
            Object.defineProperty(xhr, 'open', { value: openX, writable: true, configurable: true });
            Object.defineProperty(xhr, 'send', { value: sendX, writable: true, configurable: true });
        } catch (err) { }
    }
})();
