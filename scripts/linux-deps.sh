#!/usr/bin/env bash
# linux-deps.sh - install what warbrowse needs on Debian, Ubuntu or Fedora.
#
#   sudo scripts/linux-deps.sh build   # compilers, Qt development files, packaging tools
#   sudo scripts/linux-deps.sh test    # what the installed-package smoke test needs
#
# Uses the distribution's own Qt 6 (6.4 or newer, with Qt WebEngine).
set -euo pipefail

WHAT=${1:-build}
. /etc/os-release
FAMILY="$ID ${ID_LIKE:-}"   # Debian and Fedora do not set ID_LIKE

case "$FAMILY" in
*debian* | *ubuntu*)
    export DEBIAN_FRONTEND=noninteractive
    apt-get update
    if [ "$WHAT" = build ]; then
        apt-get install -y --no-install-recommends \
            cmake ninja-build g++ dpkg-dev file ca-certificates \
            qt6-base-dev qt6-base-dev-tools qt6-svg-dev \
            qt6-webengine-dev qt6-webengine-dev-tools libgl-dev
    else
        apt-get install -y --no-install-recommends xvfb xauth python3 ca-certificates
    fi
    ;;
*fedora*)
    if [ "$WHAT" = build ]; then
        dnf install -y cmake ninja-build gcc-c++ rpm-build file \
            qt6-qtbase-devel qt6-qtsvg-devel qt6-qtwebengine-devel libglvnd-devel
    else
        dnf install -y xorg-x11-server-Xvfb xauth python3
    fi
    ;;
*)
    echo "linux-deps.sh: unsupported distribution '$ID'" >&2
    exit 1
    ;;
esac
