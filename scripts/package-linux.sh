#!/usr/bin/env bash
# package-linux.sh - build, test and package warbrowse as an installer for
# the distribution it runs on:
#
#   Debian / Ubuntu  ->  dist/warbrowse_<version>_<distro><release>_<arch>.deb
#   Fedora           ->  dist/warbrowse-<version>-1.fc<release>.<arch>.rpm
#
#   sudo scripts/linux-deps.sh build      # once
#   scripts/package-linux.sh [--test]
#
# Build on the release you are packaging for (CI uses a container per
# release): the package depends on that release's own Qt libraries.
set -euo pipefail
cd "$(dirname "$0")/.."

TEST=0
[ "${1:-}" = "--test" ] && TEST=1

. /etc/os-release
case "$ID ${ID_LIKE:-}" in   # Debian and Fedora do not set ID_LIKE
*debian* | *ubuntu*) GEN=DEB ;;
*fedora*) GEN=RPM ;;
*) echo "package-linux.sh: unsupported distribution '$ID'" >&2; exit 1 ;;
esac

BUILD=build/package
cmake -S . -B "$BUILD" -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build "$BUILD" --parallel

if [ "$TEST" = 1 ]; then
    WARBROWSE_OFFLINE=1 QT_QPA_PLATFORM=offscreen ctest --test-dir "$BUILD" --output-on-failure
fi

rm -f "$BUILD"/*.deb "$BUILD"/*.rpm
(cd "$BUILD" && cpack -G "$GEN")
mkdir -p dist

VERSION=$(sed -n 's/^project(warbrowse VERSION \([0-9.]*\).*/\1/p' CMakeLists.txt)
if [ "$GEN" = DEB ]; then
    # One file name per release, so all of them fit on one release page.
    OUT="dist/warbrowse_${VERSION}_${ID}${VERSION_ID}_$(dpkg --print-architecture).deb"
    mv "$BUILD"/*.deb "$OUT"
    dpkg-deb --info "$OUT" | sed -n '/Package:/,$p'
else
    mv "$BUILD"/*.rpm dist/
    OUT=$(ls -t dist/*.rpm | head -n1)
    rpm -qip "$OUT"
    echo "Requires:"; rpm -qRp "$OUT" | grep -v '^rpmlib' | sed 's/^/  /'
fi
echo "Package: $OUT"
