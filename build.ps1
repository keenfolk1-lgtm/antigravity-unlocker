param(
    [switch]$SkipTests
)

$ErrorActionPreference = "Stop"

$root = $PSScriptRoot
$srcDir = Join-Path $root "src"
$distDir = Join-Path $root "dist"
$outExe = Join-Path $distDir "PixelTunnel_v4.exe"

$env:CGO_ENABLED = "0"
$env:PIXEL_TEST_LOCAL_SANDBOX = "1"

if (-not (Test-Path -LiteralPath $distDir)) {
    New-Item -ItemType Directory -Path $distDir -Force | Out-Null
}

$goCmd = Get-Command go -ErrorAction SilentlyContinue
if (-not $goCmd) {
    $fallbackGo = Join-Path $env:USERPROFILE ".local\go\bin\go.exe"
    if (Test-Path -LiteralPath $fallbackGo) {
        $goExe = $fallbackGo
    } else {
        throw "Go compiler ('go') was not found in PATH. Install Go 1.26+ (https://go.dev/dl/)."
    }
} else {
    $goExe = $goCmd.Source
}

$sysoPath = Join-Path $srcDir "rsrc_windows_amd64.syso"
$genSyso = Join-Path $srcDir "tools\gen_syso.go"
$iconSrcDir = Join-Path $srcDir "build\windows\icon_src"
$sysoInputs = @()
if (Test-Path -LiteralPath $genSyso) {
    $sysoInputs += Get-Item -LiteralPath $genSyso
}
if (Test-Path -LiteralPath $iconSrcDir) {
    $sysoInputs += Get-ChildItem -LiteralPath $iconSrcDir -Filter "*.png" -File
}
$latestSysoInputUtc = ($sysoInputs | Sort-Object -Property LastWriteTimeUtc -Descending | Select-Object -First 1).LastWriteTimeUtc
if ((Test-Path -LiteralPath $genSyso) -and ((-not (Test-Path -LiteralPath $sysoPath)) -or ($latestSysoInputUtc -gt (Get-Item -LiteralPath $sysoPath).LastWriteTimeUtc))) {
    Write-Host "[0/3] Generating Windows icon & resource .syso..."
    & $goExe -C $srcDir run .\tools\gen_syso.go
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}

if (-not $SkipTests) {
    Write-Host "[1/3] Running Go vet & offline unit tests..."
    & $goExe -C $srcDir vet ./...
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    & $goExe -C $srcDir test -v ./...
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}

Write-Host "[2/3] Compiling PixelTunnel_v4.exe (pure-Go Win32, CGO_ENABLED=0, windowsgui)..."
& $goExe -C $srcDir build -buildvcs=false -trimpath -ldflags="-s -w -H=windowsgui" -o $outExe .
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

$hash = (Get-FileHash -LiteralPath $outExe -Algorithm SHA256).Hash.ToLowerInvariant()
$sumsPath = Join-Path $distDir "SHA256SUMS.txt"
[System.IO.File]::WriteAllText($sumsPath, "$hash  PixelTunnel_v4.exe`n", (New-Object System.Text.UTF8Encoding($false)))

Write-Host "[3/3] Running isolated --selftest..."
$selfOut = & $outExe --selftest
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
$selfOut | Write-Host

Write-Host "OK: $outExe ($((Get-Item -LiteralPath $outExe).Length) bytes) SHA256=$hash"
