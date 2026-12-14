#!/usr/bin/env python3
"""integration.py - start the real browser, load pages, and check what it
detected (hosts, trackers, real connections, countries, privacy panel).

Needs network access. Works on Linux (uses xvfb-run when there is no
display), Windows and macOS (pass the executable inside the .app bundle).

Usage: python3 tests/integration.py PATH/TO/warbrowse[.exe]
Environment: WARBROWSE_TEST_URL, WARBROWSE_TEST_NEXT_URL, and
WARBROWSE_IPINFO_TOKEN (an ipinfo Lite token; without it geolocation and
the map are not checked)
"""
import json
import os
import random
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.parse

HERE = os.path.dirname(os.path.abspath(__file__))
BIN = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else "build/warbrowse")
URL = os.environ.get("WARBROWSE_TEST_URL", "https://www.cnn.com/")
NEXT = os.environ.get("WARBROWSE_TEST_NEXT_URL", "https://en.wikipedia.org/wiki/Web_tracking")

HOME = tempfile.mkdtemp(prefix="warbrowse-it-")
os.environ["WARBROWSE_HOME"] = HOME
# Software rendering: CI machines have no GPU.
os.environ.setdefault("QTWEBENGINE_CHROMIUM_FLAGS", "--disable-gpu")
os.environ.setdefault("QT_QUICK_BACKEND", "software")

PREFIX = []
if sys.platform.startswith("linux") and not os.environ.get("DISPLAY") and not os.environ.get("WAYLAND_DISPLAY"):
    if not shutil.which("xvfb-run"):
        sys.exit("no display and no xvfb-run")
    PREFIX = ["xvfb-run", "-a", "-s", "-screen 0 1440x900x24"]


def fail(msg, log=None):
    if log and os.path.exists(log):
        print(open(log, encoding="utf-8", errors="replace").read(), file=sys.stderr)
    print("FAIL:", msg, file=sys.stderr)
    sys.exit(1)


def ok(msg):
    print("ok -", msg, flush=True)


def path(name):
    return os.path.join(HOME, name)


def run(out, seconds, *args, url=URL, check=True):
    """Run the browser for `seconds` with extra `args`; return the JSON dump."""
    log = out + ".log"
    cmd = PREFIX + [BIN, "--quit-after", str(seconds), "--dump-json", out, *args]
    if url:
        cmd.append(url)
    with open(log, "w") as f:
        r = subprocess.run(cmd, stdout=f, stderr=subprocess.STDOUT, timeout=seconds + 120)
    if check and r.returncode != 0:
        fail(f"browser exited with status {r.returncode}", log)
    if not os.path.exists(out) or os.path.getsize(out) == 0:
        fail("no dump written", log)
    with open(out, encoding="utf-8") as f:
        return json.load(f)


def main():
    print("# Building the blacklist (downloads the default lists)", flush=True)
    r = subprocess.run([BIN, "--refresh-lists"], capture_output=True, text=True, timeout=600)
    print(r.stdout, end="")
    if r.returncode != 0:
        print(r.stderr, file=sys.stderr)
        fail("--refresh-lists")
    size = os.path.getsize(os.path.join(HOME, "data", "blacklist.bin"))
    if size < 1_000_000:
        fail(f"blacklist.bin is suspiciously small ({size} bytes)")
    ok(f"blacklist built ({size} bytes)")

    print(f"# Detect-only run against {URL}", flush=True)
    D = path("detect.json")
    d = run(D, 25, "--export-report", D + ".report.txt", "--export-markdown", D + ".md")
    hosts = d["hosts"]
    n = {
        "hosts": len(hosts),
        "trackers": sum(h["tracker"] for h in hosts),
        "connected": sum(bool(h["connected_ips"]) for h in hosts),
        "located": sum(bool(h["countries"]) for h in hosts),
        "countries": d["map_countries"],
        "netprocs": d["network_processes"],
        "rows": d["table_rows"],
        "dns_compared": sum(h["dns_check"] in ("Match", "Same network", "Mismatch") for h in hosts),
    }
    print("  " + " ".join(f"{k}={v}" for k, v in n.items()))
    if n["netprocs"] < 1:
        fail("no browser engine process observed")
    if n["hosts"] < 5:
        fail("too few hosts detected")
    if n["rows"] != n["hosts"]:
        fail(f"table rows ({n['rows']}) != hosts ({n['hosts']})")
    if n["trackers"] < 1:
        fail(f"no trackers detected on {URL}")
    if n["connected"] < 1:
        fail("no real connections attributed")
    if os.environ.get("WARBROWSE_IPINFO_TOKEN"):
        if n["located"] < 1:
            fail("no hosts geolocated")
        if n["countries"] < 1:
            fail("map has no destinations")
    else:
        print("  (WARBROWSE_IPINFO_TOKEN not set: geolocation and map not checked)")
    if n["dns_compared"] < 1:
        fail("no 1.1.1.1 comparisons completed")
    ok("detection, attribution, geolocation and map")

    load = d["load"]
    print("  progress:", load["text"])
    if not (load["started"] > 0 and load["hosts"] > 0 and load["page_loaded"] and load["new_connections"] > 0):
        fail(f"page load progress is inconsistent: {load}")
    ok("page load progress counts requests, hosts and connections")
    if not load.get("refreshed") or not load["text"].startswith("Refresh:"):
        fail(f"the entered address was not refreshed once automatically: {load}")
    ok("the entered address was loaded, then refreshed once")

    r = subprocess.run([sys.executable, "-I", os.path.join(HERE, "check_report.py"), D + ".report.txt", D])
    if r.returncode != 0:
        fail("privacy report export is wrong")
    ok("privacy report: prompt, summary and every table as CSV")

    r = subprocess.run([sys.executable, "-I", os.path.join(HERE, "check_markdown.py"), D + ".md", D])
    if r.returncode != 0:
        fail("Markdown export is wrong")
    ok("Markdown export: report + social post prompt, summary and every table")

    fp, cookies, storage, leaks = (len(d[k]) for k in ("fingerprinting", "cookies", "storage", "leaks"))
    third = sum(c["party"] == "3rd" for c in d["cookies"])
    print(f"  fingerprinting={fp} cookies={cookies} (3rd-party {third}) storage={storage} leaks={leaks}")
    if fp < 1:
        fail("probe reported no fingerprinting-relevant API use")
    if cookies < 1:
        fail("no cookies read from the jar")
    if storage < 1:
        fail("no web storage reported")
    if leaks < 1:
        fail("no identifier leakage detected")
    ok("privacy panel: fingerprinting, cookies, storage, leakage")

    print("# Navigation clears every table", flush=True)
    nav = run(path("nav.json"), 40, "--next-url", NEXT)
    first = ".".join(urllib.parse.urlparse(URL).hostname.split(".")[-2:])
    stale = ([h["host"] for h in nav["hosts"] if h["host"].endswith(first)]
             + [c["domain"] for c in nav["cookies"] if c["domain"].endswith(first)]
             + [s["origin"] for s in nav["storage"] if s["origin"].endswith(first)]
             + [f["script"] for f in nav["fingerprinting"] if first in f["script"]]
             + [l["sent_to"] for l in nav["leaks"] if l["sent_to"].endswith(first)])
    print(f"  now on {nav['page']}; leftovers from {first}: {stale}")
    if not nav["page"].startswith(NEXT):
        fail(f"did not navigate to {NEXT}")
    if stale:
        fail(f"tables still contain data from {first}: {stale}")
    ok("navigating clears hosts, fingerprinting, cookies, storage and leakage")

    print("# Pages of the same site add up", flush=True)
    w1 = "https://en.wikipedia.org/wiki/Web_tracking"
    w2 = "https://en.wikipedia.org/wiki/HTTP_cookie"
    one = run(path("one.json"), 20, url=w1)
    two = run(path("two.json"), 40, "--next-url", w2, url=w1)

    def req(dump):
        return sum(h["requests"] for h in dump["hosts"] if h["host"] == "en.wikipedia.org")

    print(f"  requests to en.wikipedia.org: one page={req(one)}, two pages={req(two)}")
    if req(two) <= req(one):
        fail("second page of the same site replaced the first page's results")
    ok("browsing within a site accumulates results")

    print("# Clear stops the page before emptying the tables", flush=True)
    c = run(path("clear.json"), 22, "--clear-after", "8")
    print(f"  after Clear: page={c['page']} hosts={len(c['hosts'])} requests={c['load']['started']} "
          f"cookies={len(c['cookies'])} leaks={len(c['leaks'])}")
    # Clear replaces the page with a new, empty one (no URL).
    if not (c["page"] in ("", "about:blank") and not c["hosts"] and c["table_rows"] == 0 and c["load"]["started"] == 0
            and not c["cookies"] and not c["storage"] and not c["leaks"] and not c["fingerprinting"]):
        fail("the page kept loading or reporting after Clear")
    ok("Clear stops all page activity, then everything stays empty")

    print("# Starting without a URL loads nothing", flush=True)
    b = run(path("blank.json"), 8, url=None)
    if not (b["page"] == "" and not b["hosts"] and b["load"]["started"] == 0):
        fail("a page was loaded at startup")
    ok("no default website is loaded")

    print("# Main browser caches nothing", flush=True)
    port = 20000 + random.randrange(20000)
    cache_log = path("cache.log")
    server = subprocess.Popen([sys.executable, "-I", os.path.join(HERE, "cache_server.py"), str(port), cache_log])
    try:
        time.sleep(1)
        base = f"http://127.0.0.1:{port}/"
        run(path("cache.json"), 16, "--next-url", base + "?visit=2", url=base, check=False)
    finally:
        server.kill()
        server.wait()
    lines = open(cache_log).read().splitlines() if os.path.exists(cache_log) else []
    # Distinct files: the automatic refresh of the second visit fetches them again.
    cacheable = {"/app.js", "/style.css", "/pixel.gif", "/data.json"}
    second = len({line.split(" ")[0] for line in lines if "visit=2" in line} & cacheable)
    via_sw = sum(f" {base}sw.js " in line for line in lines)
    # The first visit is loaded, then refreshed once: its script is fetched twice.
    first_fetches = sum(line.startswith(f"/app.js {base} ") for line in lines)
    print(f"  first visit fetched app.js {first_fetches} times (load + refresh)")
    if first_fetches != 2:
        print("\n".join(lines))
        fail("the first visit was not refreshed exactly once from the network")
    print(f"  second visit fetched {second}/4 cacheable files from the network; requests via a service worker: {via_sw}")
    if second != 4 or via_sw != 0:
        print("\n".join(lines))
        fail("second visit was served from a cache" if second != 4 else "a service worker answered requests")
    ok("nothing is cached between visits")

    print("All integration checks passed")


try:
    main()
finally:
    shutil.rmtree(HOME, ignore_errors=True)
