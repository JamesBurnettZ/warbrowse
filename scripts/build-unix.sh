#!/usr/bin/env bash
# build-unix.sh - build warbrowse on Linux or macOS and package it.
#
#   scripts/build-unix.sh [--test]
#
# Linux:  needs Qt 6.4+ with WebEngine (Ubuntu 24.04:
#         sudo apt install cmake ninja-build g++ qt6-base-dev qt6-webengine-dev
#              qt6-svg-dev libgl-dev)
#         Produces dist/warbrowse-<version>-linux-<arch>.tar.gz (installs
#         under /usr/local layout; uses the system's Qt at run time).
# macOS:  needs Xcode command line tools and Qt 6 (Qt online installer or
#         `aqt install-qt mac desktop <ver> clang_64 -m qtwebengine
#         qtwebchannel qtpositioning`). Set QT_ROOT_DIR or CMAKE_PREFIX_PATH.
#         Produces dist/warbrowse-<version>-macos.dmg via macdeployqt.
set -euo pipefail
cd "$(dirname "$0")/.."

TEST=0
[ "${1:-}" = "--test" ] && TEST=1

BUILD=build/release
PREFIX_ARGS=()
if [ -n "${QT_ROOT_DIR:-}" ]; then
    PREFIX_ARGS=("-DCMAKE_PREFIX_PATH=$QT_ROOT_DIR")
    export PATH="$QT_ROOT_DIR/bin:$PATH"
fi

GEN=()
command -v ninja >/dev/null && GEN=(-G Ninja)
cmake -S . -B "$BUILD" "${GEN[@]}" -DCMAKE_BUILD_TYPE=Release "${PREFIX_ARGS[@]}"
cmake --build "$BUILD" --parallel

if [ "$TEST" = 1 ]; then
    WARBROWSE_OFFLINE=1 QT_QPA_PLATFORM=offscreen ctest --test-dir "$BUILD" --output-on-failure
fi

VERSION=$(sed -n 's/^project(warbrowse VERSION \([0-9.]*\).*/\1/p' CMakeLists.txt)
mkdir -p dist

case "$(uname -s)" in
Darwin)
    APP="$BUILD/warbrowse.app"
    macdeployqt "$APP" -always-overwrite
    # Ad-hoc signature: required on Apple Silicon for the bundled helpers.
    codesign --force --deep --sign - "$APP"
    DMG="dist/warbrowse-$VERSION-macos.dmg"
    rm -f "$DMG"
    hdiutil create -volname warbrowse -srcfolder "$APP" -ov -format UDZO "$DMG"
    echo "Package: $DMG"
    ;;
*)
    STAGE=$(mktemp -d)
    DESTDIR="$STAGE" cmake --install "$BUILD" --prefix /usr/local
    TGZ="dist/warbrowse-$VERSION-linux-$(uname -m).tar.gz"
    tar -C "$STAGE" -czf "$TGZ" usr
    rm -rf "$STAGE"
    echo "Package: $TGZ  (extract with: sudo tar -C / -xzf $(basename "$TGZ"))"
    ;;
esac
