#!/usr/bin/env python3
"""cache_server.py - local HTTP server for the "no caching" test.

Serves a page whose script, image and stylesheet ask to be cached for an
hour, and a service worker that would answer from its own cache. Every
GET is logged as "PATH REFERER", so the test can check that the second
visit (loaded as /?visit=2) fetched every resource again itself.

Usage: cache_server.py PORT LOGFILE
"""
import http.server
import sys
import time

PAGE = b"""<!doctype html><html><head><title>cache test</title>
<link rel="stylesheet" href="/style.css"></head><body>
<p>cache test</p><img src="/pixel.gif"><script src="/app.js"></script>
<script>
if (navigator.serviceWorker) navigator.serviceWorker.register('/sw.js').catch(function () {});
fetch('/data.json').then(function (r) { return r.text(); });
</script></body></html>"""

SW = b"""self.addEventListener('install', e => e.waitUntil(
  caches.open('v1').then(c => c.addAll(['/app.js', '/pixel.gif', '/style.css', '/data.json']))));
self.addEventListener('activate', e => e.waitUntil(self.clients.claim()));
self.addEventListener('fetch', e => e.respondWith(
  caches.match(e.request).then(r => r || fetch(e.request))));"""

GIF = (b"GIF89a\x01\x00\x01\x00\x80\x00\x00\x00\x00\x00\xff\xff\xff!\xf9\x04\x01\x00"
       b"\x00\x00\x00,\x00\x00\x00\x00\x01\x00\x01\x00\x00\x02\x02D\x01\x00;")

FILES = {
    "/": ("text/html", PAGE, "no-store"),
    "/app.js": ("application/javascript", b"window.loaded = 1;", "public, max-age=3600"),
    "/style.css": ("text/css", b"p { color: #333 }", "public, max-age=3600"),
    "/pixel.gif": ("image/gif", GIF, "public, max-age=3600"),
    "/data.json": ("application/json", b'{"ok": true}', "public, max-age=3600"),
    "/sw.js": ("application/javascript", SW, "no-cache"),
}


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        path = self.path.split("?")[0]
        with open(sys.argv[2], "a") as log:
            log.write("%s %s %.2f\n" % (path, self.headers.get("Referer", "-"), time.time()))
        if path not in FILES:
            self.send_error(404)
            return
        ctype, body, cache = FILES[path]
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Cache-Control", cache)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


http.server.ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), Handler).serve_forever()
