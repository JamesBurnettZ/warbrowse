# warbrowse - Qt 6 / QtWebEngine tracker-detecting research browser.
#
#   cmake -B build/release -G Ninja -DCMAKE_BUILD_TYPE=Release
#   cmake --build build/release
#   ctest --test-dir build/release --output-on-failure
#
# Windows: run from an "x64 Native Tools" prompt (MSVC is required by
# QtWebEngine) or use scripts/build-windows.ps1. See README.md.
cmake_minimum_required(VERSION 3.21)
project(warbrowse VERSION 2.0.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# 6.4 is the oldest Qt with every API used here, and what Debian 12 /
# Ubuntu 24.04 ship, so Linux can build against the distribution's Qt.
find_package(Qt6 6.4 REQUIRED COMPONENTS Core Network Gui Widgets Svg WebEngineCore WebEngineWidgets Test)
qt_standard_project_setup()

if(MSVC)
    add_compile_options(/W3 /utf-8 /permissive- /Zc:__cplusplus)
    add_compile_definitions(_CRT_SECURE_NO_WARNINGS NOMINMAX WIN32_LEAN_AND_MEAN)
else()
    add_compile_options(-Wall -Wextra -Wno-unused-parameter)
endif()

# ---------------------------------------------------------------------------
# Core: everything that is not GUI. Unit tested.
# ---------------------------------------------------------------------------
set(CONNTRACK_PLATFORM_SRC)
if(WIN32)
    set(CONNTRACK_PLATFORM_SRC src/conntrack_win.cpp)
elseif(APPLE)
    set(CONNTRACK_PLATFORM_SRC src/conntrack_mac.cpp)
else()
    set(CONNTRACK_PLATFORM_SRC src/conntrack_linux.cpp)
endif()

qt_add_library(warbrowse_core STATIC
    src/analysis.cpp src/analysis.h
    src/ask.cpp src/ask.h
    src/blocklist.cpp src/blocklist.h
    src/blsources.cpp src/blsources.h
    src/config.cpp src/config.h
    src/conntrack.cpp src/conntrack.h src/conntrack_procnet.cpp ${CONNTRACK_PLATFORM_SRC}
    src/dns.cpp src/dns.h
    src/geodata.cpp src/geodata.h
    src/ini.cpp src/ini.h
    src/ipinfo.cpp src/ipinfo.h
    src/psl.cpp src/psl.h
    src/report.cpp src/report.h
    src/rowmodel.cpp src/rowmodel.h
)
target_include_directories(warbrowse_core PUBLIC src)
target_link_libraries(warbrowse_core PUBLIC Qt6::Core Qt6::Network Qt6::Gui)
if(WIN32)
    target_link_libraries(warbrowse_core PUBLIC iphlpapi ws2_32)
endif()

qt_add_resources(warbrowse_core "warbrowse_data"
    PREFIX "/"
    BASE data
    FILES
        data/world.txt
        data/countries.tsv
        data/probe.js
        data/nocache.js
        data/report-prompt.txt
        data/md-prompt.md
        data/public_suffix_list.dat
        data/warbrowse.svg
)

# ---------------------------------------------------------------------------
# The browser.
# ---------------------------------------------------------------------------
qt_add_executable(warbrowse WIN32 MACOSX_BUNDLE
    src/main.cpp
    src/mainwindow.cpp src/mainwindow.h
    src/privacy.cpp src/privacy.h
    src/dialogs.cpp src/dialogs.h
    src/geomap.cpp src/geomap.h
    src/research.cpp src/research.h
    src/widgets.cpp src/widgets.h
)
target_link_libraries(warbrowse PRIVATE warbrowse_core Qt6::Gui Qt6::Widgets Qt6::Svg
                                        Qt6::WebEngineCore Qt6::WebEngineWidgets)
target_compile_definitions(warbrowse PRIVATE WARBROWSE_VERSION="${PROJECT_VERSION}")
if(WIN32 AND EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/data/warbrowse.ico")
    target_sources(warbrowse PRIVATE data/warbrowse.rc)   # Explorer / taskbar icon
endif()
set_target_properties(warbrowse PROPERTIES
    MACOSX_BUNDLE_BUNDLE_NAME "warbrowse"
    MACOSX_BUNDLE_GUI_IDENTIFIER "io.github.warbrowse"
    MACOSX_BUNDLE_BUNDLE_VERSION "${PROJECT_VERSION}"
    MACOSX_BUNDLE_SHORT_VERSION_STRING "${PROJECT_VERSION}"
    MACOSX_BUNDLE_ICON_FILE "warbrowse.icns"
)
if(APPLE AND EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/data/warbrowse.icns")
    target_sources(warbrowse PRIVATE data/warbrowse.icns)
    set_source_files_properties(data/warbrowse.icns PROPERTIES MACOSX_PACKAGE_LOCATION Resources)
endif()

# ---------------------------------------------------------------------------
# Tests.
# ---------------------------------------------------------------------------
enable_testing()
qt_add_executable(test_units tests/test_units.cpp)
target_link_libraries(test_units PRIVATE warbrowse_core Qt6::Test)
set_target_properties(test_units PROPERTIES MACOSX_BUNDLE OFF WIN32_EXECUTABLE OFF)
add_test(NAME units COMMAND test_units)
set_tests_properties(units PROPERTIES ENVIRONMENT "WARBROWSE_HOME=${CMAKE_CURRENT_BINARY_DIR}/test-home")
# ---------------------------------------------------------------------------
# Install (Linux: cmake --install build/release --prefix /usr/local).
# Windows and macOS are packaged with windeployqt / macdeployqt instead.
# ---------------------------------------------------------------------------
include(GNUInstallDirs)
install(TARGETS warbrowse
    BUNDLE DESTINATION .
    RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
if(UNIX AND NOT APPLE)
    install(FILES data/warbrowse.desktop DESTINATION ${CMAKE_INSTALL_DATADIR}/applications
            RENAME io.github.warbrowse.desktop)
    install(FILES data/warbrowse.svg DESTINATION ${CMAKE_INSTALL_DATADIR}/icons/hicolor/scalable/apps
            RENAME io.github.warbrowse.svg)
endif()

# Renders data/warbrowse.svg into data/warbrowse.ico (not built by default).
add_executable(make_icon EXCLUDE_FROM_ALL tools/make_icon.cpp)
target_link_libraries(make_icon PRIVATE Qt6::Gui Qt6::Svg)

# ---------------------------------------------------------------------------
# Linux packages: `cpack -G DEB` (Debian, Ubuntu) and `cpack -G RPM`
# (Fedora), built on the target distribution against its own Qt, so the
# package depends on the distribution's Qt packages. Windows uses Inno Setup
# (installer/warbrowse.iss) and macOS a DMG (scripts/build-unix.sh).
# ---------------------------------------------------------------------------
set(CPACK_PACKAGE_NAME warbrowse)
set(CPACK_PACKAGE_VENDOR "James Burnett")
set(CPACK_PACKAGE_CONTACT "James Burnett <jamesburnettz@proton.me>")
set(CPACK_PACKAGE_DESCRIPTION_SUMMARY "Web browser that shows which trackers a site uses and where its data goes")
set(CPACK_PACKAGE_DESCRIPTION "warbrowse is a research browser built on Qt WebEngine (Chromium). It records
every host a page contacts, flags trackers from public blocklists, follows the
real TCP connections to their countries on a world map, and reports browser
fingerprinting, cookies, storage and identifiers sent to third parties.")
set(CPACK_PACKAGE_HOMEPAGE_URL "https://github.com/JamesBurnettZ/warbrowse")
set(CPACK_PACKAGING_INSTALL_PREFIX /usr)
set(CPACK_STRIP_FILES ON)

# Debian / Ubuntu: library dependencies come from dpkg-shlibdeps; the engine
# helper process and the Qt platform plugins are not linked libraries, so
# they are named explicitly.
set(CPACK_DEBIAN_FILE_NAME DEB-DEFAULT)
set(CPACK_DEBIAN_PACKAGE_SHLIBDEPS ON)
set(CPACK_DEBIAN_PACKAGE_DEPENDS "libqt6webenginecore6-bin, qt6-qpa-plugins")
set(CPACK_DEBIAN_PACKAGE_RECOMMENDS "qt6-wayland, qt6-svg-plugins")
set(CPACK_DEBIAN_PACKAGE_SECTION web)

# Fedora: rpmbuild finds the library dependencies (qt6-qtwebengine,
# qt6-qtbase-gui, …) itself.
set(CPACK_RPM_FILE_NAME RPM-DEFAULT)
set(CPACK_RPM_PACKAGE_RELEASE 1)
set(CPACK_RPM_PACKAGE_RELEASE_DIST ON)
set(CPACK_RPM_PACKAGE_GROUP "Applications/Internet")
set(CPACK_RPM_PACKAGE_SUGGESTS "qt6-qtwayland")
set(CPACK_RPM_EXCLUDE_FROM_AUTO_FILELIST_ADDITION
    /usr/share/applications /usr/share/icons /usr/share/icons/hicolor
    /usr/share/icons/hicolor/scalable /usr/share/icons/hicolor/scalable/apps)
include(CPack)
