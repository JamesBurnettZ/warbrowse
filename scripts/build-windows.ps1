<#
.SYNOPSIS
  Build warbrowse for Windows and package it as a self-contained zip.

.DESCRIPTION
  Needs Visual Studio 2022 (or its Build Tools) with the C++ workload and
  Qt 6 for MSVC 2022 64-bit with the Qt WebEngine module (QtWebEngine only
  supports MSVC on Windows). Run from any PowerShell; the MSVC environment
  is loaded automatically when cl.exe is not on PATH.

  Results in dist\:
    warbrowse-<version>-windows-x64\            ready to run (double-click the exe)
    warbrowse-<version>-windows-x64.zip         the same folder, zipped
    warbrowse-<version>-windows-x64-setup.exe   installer (needs Inno Setup 6)

.EXAMPLE
  .\scripts\build-windows.ps1 -QtDir C:\Qt\6.10.3\msvc2022_64
.EXAMPLE
  .\scripts\build-windows.ps1 -Test     # also run the unit tests
#>
param(
    [string]$QtDir = $env:QT_ROOT_DIR,
    [string]$BuildDir = "build\windows",
    [switch]$Test,
    [switch]$Installer   # fail if Inno Setup is missing (CI)
)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

# --- MSVC -------------------------------------------------------------------
if (-not (Get-Command cl.exe -ErrorAction SilentlyContinue)) {
    $vswhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
    if (-not (Test-Path $vswhere)) { throw "Visual Studio 2022 / Build Tools not found (no vswhere.exe)." }
    $vs = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
    if (-not $vs) { throw "No Visual Studio installation with the C++ x64 tools." }
    $vcvars = Join-Path $vs 'VC\Auxiliary\Build\vcvars64.bat'
    foreach ($line in (cmd /c "`"$vcvars`" >nul && set")) {
        $i = $line.IndexOf('=')
        if ($i -gt 0) { Set-Item -Path ("env:" + $line.Substring(0, $i)) -Value $line.Substring($i + 1) }
    }
    # CMake and Ninja ship with Visual Studio.
    $cmakeDir = Join-Path $vs 'Common7\IDE\CommonExtensions\Microsoft\CMake'
    $env:PATH = "$cmakeDir\CMake\bin;$cmakeDir\Ninja;$env:PATH"
}

# --- Qt ---------------------------------------------------------------------
if (-not $QtDir) {
    $QtDir = Get-ChildItem 'C:\Qt' -Directory -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -match '^6\.' } | Sort-Object { [version]$_.Name } -Descending |
        ForEach-Object { Join-Path $_.FullName 'msvc2022_64' } | Where-Object { Test-Path $_ } | Select-Object -First 1
}
if (-not $QtDir -or -not (Test-Path "$QtDir\bin\windeployqt.exe")) {
    throw "Qt for MSVC 2022 64-bit not found. Pass -QtDir C:\Qt\<version>\msvc2022_64 or set QT_ROOT_DIR."
}
if (-not (Test-Path "$QtDir\bin\QtWebEngineProcess.exe")) { throw "Qt in $QtDir lacks the Qt WebEngine module." }
$env:PATH = "$QtDir\bin;$env:PATH"
Write-Host "Qt: $QtDir"

# --- Build ------------------------------------------------------------------
cmake -S . -B $BuildDir -G Ninja -DCMAKE_BUILD_TYPE=Release "-DCMAKE_PREFIX_PATH=$QtDir"
if ($LASTEXITCODE) { throw "cmake configure failed" }
cmake --build $BuildDir
if ($LASTEXITCODE) { throw "build failed" }

if ($Test) {
    $env:WARBROWSE_OFFLINE = '1'
    ctest --test-dir $BuildDir --output-on-failure
    if ($LASTEXITCODE) { throw "unit tests failed" }
}

# --- Package ----------------------------------------------------------------
$version = (Select-String -Path CMakeLists.txt -Pattern 'project\(warbrowse VERSION ([0-9.]+)').Matches[0].Groups[1].Value
$name = "warbrowse-$version-windows-x64"
$stage = Join-Path $root "dist\$name"
if (Test-Path $stage) {
    # Never delete a folder warbrowse is running from (a partial delete
    # would break that copy): package next to it instead.
    $running = Get-Process warbrowse, QtWebEngineProcess -ErrorAction SilentlyContinue |
        Where-Object { $_.Path -and $_.Path.StartsWith("$stage\", [StringComparison]::OrdinalIgnoreCase) }
    if ($running) {
        $name = "$name-" + (Get-Date -Format 'yyyyMMdd-HHmm')
        $stage = Join-Path $root "dist\$name"
        Write-Warning "warbrowse is running from the dist folder; writing $stage instead"
    } else {
        Remove-Item -Recurse -Force $stage
    }
}
New-Item -ItemType Directory -Force $stage | Out-Null
Copy-Item "$BuildDir\warbrowse.exe" $stage

# Copies Qt, QtWebEngineProcess and the MSVC runtime next to an exe, so it
# starts on double-click without Qt on PATH or the VC++ Redistributable.
function Deploy-Next-To([string]$exe) {
    $dir = Split-Path -Parent $exe
    # Warnings go to stderr (e.g. the unused NMEA position plugin's serial
    # port library); only the exit code means failure.
    $ErrorActionPreference = 'Continue'
    windeployqt --release --no-translations --no-system-d3d-compiler --no-opengl-sw $exe 2>&1 | Out-Null
    $ErrorActionPreference = 'Stop'
    if ($LASTEXITCODE) { throw "windeployqt failed" }
    if ($env:VCToolsRedistDir) {
        $crt = Get-ChildItem "$env:VCToolsRedistDir\x64" -Directory -Filter 'Microsoft.VC*.CRT' | Select-Object -First 1
        if ($crt) { Copy-Item "$($crt.FullName)\*.dll" $dir -Force }
    }
    Remove-Item "$dir\vc_redist*.exe" -ErrorAction SilentlyContinue
}
Deploy-Next-To "$stage\warbrowse.exe"
Deploy-Next-To (Resolve-Path "$BuildDir\warbrowse.exe").Path   # the build output runs too
Copy-Item README.md $stage -ErrorAction SilentlyContinue

$zip = Join-Path $root "dist\$name.zip"
if (Test-Path $zip) { Remove-Item -Force $zip }
Compress-Archive -Path "$stage\*" -DestinationPath $zip
# Installer (Inno Setup), when ISCC is available.
$iscc = @((Get-Command iscc.exe -ErrorAction SilentlyContinue).Source,
          "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe",
          "$env:ProgramFiles\Inno Setup 6\ISCC.exe",
          "$env:LOCALAPPDATA\Programs\Inno Setup 6\ISCC.exe") | Where-Object { $_ -and (Test-Path $_) } | Select-Object -First 1
if ($iscc) {
    & $iscc /Q "/DAppVersion=$version" "/DSourceDir=$stage" "/DOutputDir=$(Join-Path $root 'dist')" installer\warbrowse.iss
    if ($LASTEXITCODE) { throw "Inno Setup failed" }
    Write-Host "Installer:    $(Join-Path $root "dist\warbrowse-$version-windows-x64-setup.exe")"
} elseif ($Installer) {
    throw "Inno Setup 6 not found (winget install JRSoftware.InnoSetup)"
} else {
    Write-Host "Inno Setup not found: skipping the installer (winget install JRSoftware.InnoSetup)"
}

Write-Host "Ready to run: $stage\warbrowse.exe"
Write-Host "Package:      $zip  (extract it before running; an exe started from inside a zip finds no DLLs)"
