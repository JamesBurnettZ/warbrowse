# warbrowse

**A web browser that shows you who is watching.** Load any website and
warbrowse lists every company the page talks to, flags the known trackers,
follows the real network connections to the countries they go to, and
catches the fingerprinting scripts, tracking cookies and identifiers that
are passed between ad networks behind the scenes.

It runs on **Windows, Linux and macOS**, and is built on Qt 6 and Qt
WebEngine (Chromium), so pages load as they would in Chrome.

![warbrowse measuring fandom.com: 77 trackers, connections to three countries, and identifiers being synced between ad networks](docs/screenshots/main.png)

## What it shows

- **Every host a page contacts**, with the tracker lists that flag it
  (StevenBlack, HaGeZi, OISD, plus your own), first or third party, IP
  addresses, country and network operator.
- **Where your data really goes.** warbrowse watches the browser engine's
  actual TCP connections, not just the URLs, and draws them on a world
  map. Red lines carry trackers.
- **Fingerprinting:** scripts reading the canvas, WebGL, audio, fonts,
  screen and navigator properties to identify you without cookies.
- **Cookies and storage**, including which third-party script wrote a
  "first-party" cookie.
- **Identifier leakage:** cookie IDs, emails, hashed emails, click IDs and
  device IDs sent to third parties, including ID syncing between ad
  networks.
- **DNS check:** each host is also looked up with an independent resolver
  (1.1.1.1 by default) to spot geo-steering or tampering.
- **AI-ready reports:** export everything as a prompt plus data, paste it
  into an AI assistant, and get a scored privacy report and a short social
  media post.

warbrowse is a measurement tool, so **it never blocks anything**, and it
caches nothing, so every visit is measured as a first visit.

![The Cookies tab: identifier cookies set by third-party ad networks, with their lifetimes](docs/screenshots/cookies.png)

## Install

Download the file for your system from the
[**Releases**](https://github.com/JamesBurnettZ/warbrowse/releases) page.

| System | File | How to install |
|---|---|---|
| **Windows** 10 / 11 (64-bit) | `warbrowse-<version>-windows-x64-setup.exe` | Run it. Installs for your user without administrator rights. Remove it in *Settings → Apps*. |
| Windows, portable | `warbrowse-<version>-windows-x64.zip` | Extract the whole zip, then run `warbrowse.exe` (not from inside the zip). |
| **Debian 13** | `warbrowse_<version>_debian13_amd64.deb` | `sudo apt install ./warbrowse_<version>_debian13_amd64.deb` |
| **Ubuntu 26.04 LTS** | `warbrowse_<version>_ubuntu26.04_amd64.deb` | `sudo apt install ./warbrowse_<version>_ubuntu26.04_amd64.deb` |
| **Ubuntu 26.10** | `warbrowse_<version>_ubuntu26.10_amd64.deb` | `sudo apt install ./warbrowse_<version>_ubuntu26.10_amd64.deb` |
| **Fedora 45** | `warbrowse-<version>-1.fc45.x86_64.rpm` | `sudo dnf install ./warbrowse-<version>-1.fc45.x86_64.rpm` |
| macOS 12+ | `warbrowse-<version>-macos.dmg` | Drag to Applications. The app is not notarized: the first time, right-click it → **Open**. |

Use the `.deb` built for your exact release: it depends on that release's
own Qt libraries, which `apt` installs automatically (so does `dnf` on
Fedora). Remove it with `sudo apt remove warbrowse` or
`sudo dnf remove warbrowse`.

Windows SmartScreen may warn that the installer is from an unknown
publisher, because it is not code-signed. Click **More info → Run anyway**.

## Getting started

1. **Get a free ipinfo token** (for countries and networks): sign up at
   <https://ipinfo.io/signup>, copy your token, and paste it into
   **Settings… → ipinfo token**. Without one, everything works except the
   country, network and map. No token ships with warbrowse.
2. On first start warbrowse downloads the tracker blocklists in the
   background (about 420,000 domains). The status bar shows when they are
   ready.
3. Type an address and press Enter. warbrowse loads the page, waits until
   it goes quiet, then refreshes it once to catch trackers that only load
   on a second visit.
4. Accept or reject the cookie banner, click around the site, and watch the
   tables and the map fill up. Press **Clear** to start over with a fresh,
   empty browser.
5. **Export Markdown…** or **Export report…** to get an AI-written privacy
   report.

warbrowse starts with a blank page and loads nothing until you enter an
address, so no site is contacted before you choose what to measure.

## Measuring a site

- **Each address you enter is loaded twice.** The page loads normally,
  and once it has gone quiet (no new request for 3 s, or at most 15 s
  after it finished loading) warbrowse refreshes it once, bypassing any
  cache. Both loads count, which catches rotating ads, scripts that only
  run for returning visitors (the first load's cookies are kept) and lazy
  loaders. The progress bar reads "… · refreshing once when quiet" while
  waiting and "Refresh: …" during the second load. Only addresses typed in
  the URL bar (or given on the command line) are refreshed; following a
  link first cancels it. Turn this off in Settings.
- **Pages of the same site add up.** Click around a site and the tables
  and map keep growing.
- **A different site starts a new measurement.** Everything is cleared
  automatically. Redirects count as the site that finally loads.
- **Clear** stops the page, then replaces the whole browsing profile with a
  new, empty one: cookies, storage and caches are gone, and the next load
  is a true first visit, cookie banner included.

**Cookie banners decide a lot.** Many sites hold back their ad and tracking
stack until you accept. On CNN, accepting the banner raised one page from 9
trackers to over 200. To measure both states, load the site, note the
results, accept the banner, keep browsing, and press Clear before the next
run. Results also vary between loads because ad auctions and ID syncing
differ each time.

Every table is sorted most severe first:

- **Hosts:** blacklisted (more lists ranks higher), then DNS mismatches, then third parties.
- **Fingerprinting:** verdict, then tracker-listed scripts.
- **Cookies and storage:** tracker-listed, identifier-like values and third party first, then long lifetimes.
- **Identifier leakage:** emails, then hashed emails, cookie/storage IDs, user IDs, click IDs, page URLs and screen size.

Click a column header to sort by that column instead. **Double-click a
host** to research its domain in a separate **Research** window (a Brave
Search query asking for a privacy summary and a 1–5 score). That window is
a separate process with its own engine and network stack, so nothing done
there appears in the measurements.

## The window

| Area | Shows |
|---|---|
| Top left | The browser, with a progress bar: `Loaded in 4.2 s — 494 requests · 27 hosts · 40 new connections` |
| Top right | World map from your country to every country contacted. Solid line = connection seen; dashed = DNS answer only; red = includes trackers. Hover a country for its hosts. |
| Bottom left | **Detected hosts**: domain, tracker lists, party, requests, connection status, IPs, country, network, DNS check. Filter by text or by trackers / third parties / mismatches. |
| Bottom right | **Fingerprinting · Cookies · Storage · Identifier leakage** tabs (below) |
| Status bar | Totals, blacklist size, DNS server |

| Tab | Shows |
|---|---|
| **Fingerprinting** | Per script: canvas readout, WebGL renderer queries, audio fingerprinting, font probing, WebRTC, navigator/screen/battery/media-device/permission reads. Verdict: **Likely** (several techniques combined), **Possible**, **Low**. Hover for exact call counts. |
| **Cookies** | Cookies created or changed by the page: party, lifetime, flags, whether the value looks like an identifier, and **which script set it** when a third-party script wrote a first-party cookie. |
| **Storage** | localStorage, sessionStorage and IndexedDB, with the script that wrote each key. |
| **Identifier leakage** | Third-party requests (URLs, beacons, fetch/XHR bodies) carrying the page URL, click IDs (gclid, fbclid…), emails or hashed emails, user/device IDs, screen size, or **values of another domain's cookies/storage** (ID syncing). The *Matches* column names the cookie. |

Third-party cookies are allowed by default (as in Chrome), so you see what
sites actually set. Identifier detection is heuristic: hover a row to check
a finding before citing it.

## Reports

Both exports put an AI prompt in front of the measurement data. Paste the
whole file into an AI assistant (ChatGPT, Claude, Gemini…); one that can
browse the web researches the domains best. The prompts use fixed rules
and scoring, so repeated runs on the same data give comparable results.

**Export Markdown…** (above the hosts table) saves
`warbrowse-<site>-<date>.md` and asks the AI for:

- a **full privacy report** in Markdown with a final **1–5 privacy score**
  (5 = most serious), and
- a **social media post** of at most 280 characters: the site, its score
  and the 2–3 most striking facts, plain text, no links or @-mentions, at
  most 2 hashtags, neutral tone.

The data follows as Markdown tables (Measurement Summary, Domains, Detected
Hosts, Fingerprinting, Cookies, Storage, Identifier Leakage), so the file
is also readable on its own.

**Export report…** (toolbar) saves `privacy-report-<site>-<date>.txt`
with the data as CSV blocks, and asks for the report as a self-contained
**HTML** file and a **PDF**.

The score is built the same way in both:

| Category | Max | From |
|---|---|---|
| A. Tracking companies | 30 | the AI's research on each third-party domain |
| B. Blocklisted domains | 10 | domains on tracker lists |
| C. Fingerprinting | 20 | Likely / Possible scripts |
| D. Cookies and storage | 15 | identifier cookies and storage items |
| E. Identifier leakage | 20 | emails, hashed emails, ID syncing, user IDs… |
| F. Data destinations | 5 | foreign countries + DNS mismatches |

Cookie and storage **values are never exported**, only whether they look
like identifiers. Leaked values (up to 120 characters) are kept as
evidence. Review a file before sharing it.

## Settings

- **Origin country**: where the map lines start (default `US`).
- **Map style**: dark (default), light, or follow the desktop theme.
- **Third-party cookies**: allowed (default, like Chrome) or blocked.
- **DNS resolver** for the DNS check: Cloudflare, Quad9, Google, OpenDNS,
  any IPv4 server, or "system only" (turns the check off).
- **ipinfo token**: your free ipinfo Lite token. It is stored only in your
  local settings file, which is readable only by you. You can also set the
  `WARBROWSE_IPINFO_TOKEN` environment variable instead (never saved).
- **Refresh each address once after it loads** (default on).
- **List auto-refresh** interval.

**Blocklists…** lets you enable, add, edit and remove list sources. A
source is either *exact host* (hosts files such as StevenBlack) or *host +
subdomains* (wildcard lists such as OISD and HaGeZi). Supported formats:
hosts files, plain domains, `*.wildcard`, Adblock `||domain^` and dnsmasq
`address=/domain/`. The tabs hold your own **custom blacklist** and an
**allowlist** that overrides everything.

## How it works

| What | How |
|---|---|
| Hostnames requested | A `QWebEngineUrlRequestInterceptor` sees every request the page makes, redirects included |
| Tracker detection | Hostname matched against one merged blacklist built from the enabled lists |
| Real connections | The browser engine's TCP sockets, read from the OS without privileges: `GetExtendedTcpTable` (Windows), `/proc/<pid>/fd` + `/proc/<pid>/net/tcp{,6}` (Linux), libproc (macOS) |
| IP ↔ hostname | Each host is resolved through the system resolver, the same path the browser uses; connections are attributed by IP |
| DNS check | Each host is also resolved with your chosen server and compared: **Match**, **Same network** (another CDN edge of the same operator, normal) or **Mismatch** (a different operator: geo-steering, a filtering resolver or tampering) |
| Location | ipinfo Lite: country and network (ASN) for every IP, cached for 7 days |
| Map | Bundled Natural Earth country outlines drawn locally, so the map makes no network requests |
| Fingerprinting, cookies, storage, leakage | An injected probe (`data/probe.js`) runs in every frame before the page's scripts, records which script calls each sensitive API, and reports to the app |

**No caching:** the browsing profile is off the record with the HTTP cache
off, its in-memory caches are cleared after every page load, and the
back/forward cache, service workers and the Cache API are disabled.
Cookies and storage are kept until Clear or exit, like a normal browser.
Nothing is kept between runs.

QtWebEngine runs Chromium's network service inside the application, so
warbrowse's own traffic (ipinfo lookups, list downloads) is left out of the
results by address. Connections that match no requested hostname
(WebSockets, preconnects) are listed as `(unknown)` with their reverse-DNS
name.

## Files

| | Linux | Windows | macOS |
|---|---|---|---|
| settings, list sources, custom lists | `~/.config/warbrowse/` | `%LOCALAPPDATA%\warbrowse\` | `~/Library/Preferences/warbrowse/` |
| downloaded lists, ipinfo cache | `~/.cache/warbrowse/` | `%LOCALAPPDATA%\cache\warbrowse\` | `~/Library/Caches/warbrowse/` |
| compiled blacklist | `~/.local/share/warbrowse/` | `%LOCALAPPDATA%\warbrowse\` | `~/Library/Application Support/warbrowse/` |

Set `WARBROWSE_HOME` to keep everything under one directory instead.

## Limitations

- Locations are country-level: ipinfo Lite gives the country and network, not a city.
- Anycast addresses (Cloudflare, Google) are placed in the country ipinfo
  assigns them, although your traffic is served nearby.
- A connection is linked to every hostname that resolves to its IP, so
  hosts sharing a CDN address share that connection.
- Scripts loaded via `eval` or blobs show as "(inline)", and a page could
  detect or bypass the probe.
- The custom DNS server must be IPv4.

## Building from source

You need CMake 3.21+, a C++17 compiler and Qt **6.4 or newer** with **Qt
WebEngine** (which brings Qt WebChannel and Qt Positioning).

### Windows

Install the Visual Studio 2022 Build Tools ("Desktop development with
C++"), Qt for **MSVC 2022 64-bit** with Qt WebEngine (Qt online installer,
or `aqt install-qt windows desktop 6.10.3 win64_msvc2022_64 -m qtwebengine qtwebchannel qtpositioning`),
and optionally Inno Setup 6 (`winget install JRSoftware.InnoSetup`) for the
installer. Qt WebEngine does not support MinGW.

```powershell
.\scripts\build-windows.ps1 -QtDir C:\Qt\6.10.3\msvc2022_64 -Test
```

This writes to `dist\`: a ready-to-run folder, the same as a zip, and the
installer. Both include Qt and the MSVC runtime, so nothing else has to
be installed on the target PC.

### Debian, Ubuntu, Fedora

```sh
sudo bash scripts/linux-deps.sh build      # compilers, Qt, packaging tools
bash scripts/package-linux.sh --test       # build, unit tests, .deb or .rpm in dist/
sudo bash scripts/smoke-test-linux.sh dist/warbrowse*   # optional: install and start it
```

Or just build and run without packaging:

```sh
cmake -B build/release -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build/release
build/release/warbrowse https://example.com
```

### macOS

Install the Xcode command line tools, `brew install cmake ninja`, and Qt
(`clang_64`) with Qt WebEngine, then:

```sh
QT_ROOT_DIR=~/Qt/6.10.3/macos bash scripts/build-unix.sh --test
```

### Tests

- `ctest --test-dir <build dir> --output-on-failure` runs the unit tests.
  Set `WARBROWSE_OFFLINE=1` to skip the few that need the Internet.
- `python3 tests/integration.py <path to warbrowse>` drives the real
  browser against live sites: detection, the automatic refresh, both
  exports, the privacy tabs, navigation, Clear and the no-cache
  guarantee. Set `WARBROWSE_IPINFO_TOKEN` to also check geolocation and
  the map. On Linux without a display it uses `xvfb-run`.

### Continuous integration

`.github/workflows/build.yml` runs on every push and pull request:

| Job | Runs on | Produces |
|---|---|---|
| windows | Windows Server 2022, Qt 6.10.3 | `setup.exe` installer and portable zip |
| linux (debian-13, ubuntu-26.04, ubuntu-26.10, fedora-45) | a container of each release, with that release's own Qt | `.deb` / `.rpm` |
| install test | a fresh container of each release | installs the package and starts the browser |
| macos | latest macOS (Apple Silicon), Qt 6.10.3 | `.dmg` |

The packages appear under **Artifacts** on each workflow run. Pushing a
tag such as `v0.2.0` publishes them on a GitHub release. To also run the
online integration tests, start the workflow by hand (**Actions → build →
Run workflow**, tick *integration*). Add an `IPINFO_TOKEN` repository
secret to include geolocation in them.

## Source layout

```
src/main.cpp          command line, start-up
src/mainwindow.cpp    main window, request/connection tracking and attribution
src/privacy.cpp       Fingerprinting / Cookies / Storage / Identifier leakage tabs
src/research.cpp      Research window (separate process)
src/dialogs.cpp       Settings dialog and Blocklists window
src/geomap.cpp        world map widget
src/widgets.cpp       shared table and sorting helpers
--- core library (no GUI, unit tested) ---
src/analysis.cpp      fingerprint verdicts, identifier and leak detection
src/blocklist.cpp     list parsing, merging, matching
src/blsources.cpp     list sources and download/refresh
src/conntrack*.cpp    TCP connection observer (per-platform back ends)
src/dns.cpp           system and custom-server DNS lookups
src/ipinfo.cpp        ipinfo Lite client with cache
src/psl.cpp           registrable domains (Public Suffix List)
src/report.cpp        report and Markdown export
src/rowmodel.cpp      table model used by every table
src/config.cpp, ini.cpp, geodata.cpp, ask.cpp
data/                 probe.js, nocache.js, map data, AI prompts, icons
installer/            Windows installer (Inno Setup)
scripts/              build and packaging scripts
tests/                unit tests (Qt Test) and the integration test
tools/                icon and map data generators
```
