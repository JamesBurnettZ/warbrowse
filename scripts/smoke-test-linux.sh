#!/usr/bin/env bash
# smoke-test-linux.sh - install a warbrowse .deb or .rpm on a clean system
# and check that it starts, renders a page and exits cleanly.
#
#   sudo scripts/smoke-test-linux.sh dist/warbrowse_<...>.deb
#
# CI runs this in a fresh container of each target release, so a missing
# package dependency fails here rather than on a user's machine.
set -euo pipefail

PKG=${1:?usage: smoke-test-linux.sh PACKAGE}
case "$PKG" in
*.deb) DEBIAN_FRONTEND=noninteractive apt-get install -y "./${PKG#./}" ;;
*.rpm) dnf install -y "$PKG" ;;
*) echo "not a .deb or .rpm: $PKG" >&2; exit 1 ;;
esac

command -v warbrowse
test -f /usr/share/applications/io.github.warbrowse.desktop
test -f /usr/share/icons/hicolor/scalable/apps/io.github.warbrowse.svg

QT_QPA_PLATFORM=offscreen warbrowse --version

# Start the browser on a local page for a few seconds and check that it
# wrote its state. Chromium's sandbox refuses to run as root (containers).
export WARBROWSE_HOME=$(mktemp -d)
[ "$(id -u)" = 0 ] && export QTWEBENGINE_DISABLE_SANDBOX=1
export QTWEBENGINE_CHROMIUM_FLAGS="--disable-gpu"
DUMP="$WARBROWSE_HOME/dump.json"
PAGE="$WARBROWSE_HOME/page.html"
echo '<!doctype html><title>smoke</title><p>warbrowse smoke test' > "$PAGE"
timeout 120 xvfb-run -a warbrowse --quit-after 10 --dump-json "$DUMP" "file://$PAGE"
python3 - "$DUMP" <<'EOF'
import json, sys
d = json.load(open(sys.argv[1]))
page = d.get("page", "")
print("dump ok, page:", page)
assert page.startswith("file://"), page
EOF
echo "Smoke test passed"
