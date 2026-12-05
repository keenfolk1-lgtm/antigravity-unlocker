param(
    [switch]$SkipFrontend,
    [switch]$SkipTests
)

$ErrorActionPreference = 'Stop'
$rootDir = $PSScriptRoot
$frontendDir = Join-Path $rootDir 'frontend'
$distDir = Join-Path $rootDir 'dist'

$scratch = 'C:\Users\keenfolk\.gemini\antigravity\brain\fb333d47-3d34-452a-87ad-7d3f6ab27f6b\scratch'
$env:GOCACHE = Join-Path $scratch 'gocache'
$env:GOTMPDIR = Join-Path $scratch 'gotmp'
$env:NPM_CONFIG_CACHE = Join-Path $scratch 'npm-cache'
$env:CGO_ENABLED = '0'
$env:PIXEL_TEST_LOCAL_SANDBOX = '1'

foreach ($d in @($distDir, $env:GOCACHE, $env:GOTMPDIR, $env:NPM_CONFIG_CACHE)) {
    if (-not (Test-Path -LiteralPath $d)) {
        New-Item -ItemType Directory -Path $d -Force | Out-Null
    }
}

$goExe = 'C:\Users\keenfolk\.local\go\bin\go.exe'
if (-not (Test-Path -LiteralPath $goExe)) {
    $goExe = (Get-Command go.exe -ErrorAction Stop).Source
}

$sysoPath = Join-Path $rootDir 'rsrc_windows_amd64.syso'
$genSyso = Join-Path $rootDir 'tools\gen_syso.go'
if ((Test-Path -LiteralPath $genSyso) -and ((-not (Test-Path -LiteralPath $sysoPath)) -or ((Get-Item -LiteralPath $genSyso).LastWriteTimeUtc -gt (Get-Item -LiteralPath $sysoPath).LastWriteTimeUtc))) {
    Write-Host '[0/4] Generating Windows icon & resource .syso...'
    & $goExe -C $rootDir run .\tools\gen_syso.go
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}

if (-not $SkipFrontend) {
    Write-Host '[1/4] Building frontend (Vite + React + TS)...'
    & npm.cmd --prefix $frontendDir run build
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}

if (-not $SkipTests) {
    Write-Host '[2/4] Running Go vet & offline unit tests...'
    & $goExe -C $rootDir vet ./...
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    & $goExe -C $rootDir test -v ./...
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}

function Test-WritableExePath([string]$p) {
    if (-not (Test-Path -LiteralPath $p)) { return $true }
    try {
        $fs = [System.IO.File]::Open($p, 'Open', 'ReadWrite', 'None')
        $fs.Close()
        return $true
    } catch {
        return $false
    }
}

$candidates = @(
    (Join-Path $distDir 'PixelTunnel_v4.exe'),
    (Join-Path $distDir 'PixelTunnel_v4_live.exe'),
    (Join-Path $distDir 'PixelTunnel_v4_next.exe'),
    (Join-Path $distDir ("PixelTunnel_v4_" + (Get-Date -Format 'HHmmss') + ".exe"))
)
$outExe = $null
foreach ($c in $candidates) {
    if (Test-WritableExePath $c) {
        $outExe = $c
        break
    }
}
if ($outExe -ne $candidates[0]) {
    Write-Host "NOTE: PixelTunnel_v4.exe is currently open/locked; writing to $outExe"
}

Write-Host '[3/4] Compiling single-binary Wails v2 executable (CGO_ENABLED=0, windowsgui)...'
& $goExe -C $rootDir build -tags production -trimpath -ldflags='-s -w -H=windowsgui' -o $outExe .
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

$fi = Get-Item -LiteralPath $outExe
$sizeMB = [Math]::Round($fi.Length / 1MB, 2)
$hash = (Get-FileHash -LiteralPath $outExe -Algorithm SHA256).Hash

Write-Host '[4/4] Running Win32 icon resource check & isolated --selftest...'
Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
public static class WinResCheck {
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern IntPtr LoadLibraryExW(string lpLibFileName, IntPtr hFile, uint dwFlags);
    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool FreeLibrary(IntPtr hModule);
    [DllImport("user32.dll", SetLastError = true)]
    public static extern IntPtr LoadImageW(IntPtr hInst, IntPtr name, uint type, int cx, int cy, uint fuLoad);
    [DllImport("user32.dll", SetLastError = true)]
    public static extern bool DestroyIcon(IntPtr hIcon);
    public static bool HasIconID(string path, int id) {
        IntPtr mod = LoadLibraryExW(path, IntPtr.Zero, 0x00000002);
        if (mod == IntPtr.Zero) return false;
        try {
            IntPtr ico = LoadImageW(mod, (IntPtr)id, 1, 32, 32, 0);
            if (ico != IntPtr.Zero) { DestroyIcon(ico); return true; }
            return false;
        } finally {
            FreeLibrary(mod);
        }
    }
}
"@ -ErrorAction SilentlyContinue | Out-Null

if (-not ([WinResCheck]::HasIconID($outExe, 3))) {
    Write-Error "Compiled executable missing Win32 RT_GROUP_ICON ID 3 (Wails AppIconID): $outExe"
    exit 1
}

$selfOut = & $outExe --selftest
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
$selfOut | Write-Host

Write-Host "BUILD OK: $outExe ($sizeMB MB) SHA256=$hash"
