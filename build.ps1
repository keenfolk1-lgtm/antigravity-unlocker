param(
    [switch]$SkipFrontend,
    [switch]$SkipTests
)

$ErrorActionPreference = "Stop"

$root = $PSScriptRoot
$srcDir = Join-Path $root "src"
$frontendDir = Join-Path $srcDir "frontend"
$distDir = Join-Path $root "dist"
$outExe = Join-Path $distDir "PixelTunnel_v4.exe"

$env:CGO_ENABLED = "0"
$env:PIXEL_TEST_LOCAL_SANDBOX = "1"

if (-not (Test-Path -LiteralPath $distDir)) {
    New-Item -ItemType Directory -Path $distDir -Force | Out-Null
}

$goCmd = Get-Command go -ErrorAction SilentlyContinue
if (-not $goCmd) {
    throw "Go compiler ('go') was not found in PATH. Install Go 1.26+ (https://go.dev/dl/)."
}

$sysoPath = Join-Path $srcDir "rsrc_windows_amd64.syso"
$genSyso = Join-Path $srcDir "tools\gen_syso.go"
if ((Test-Path -LiteralPath $genSyso) -and ((-not (Test-Path -LiteralPath $sysoPath)) -or ((Get-Item -LiteralPath $genSyso).LastWriteTimeUtc -gt (Get-Item -LiteralPath $sysoPath).LastWriteTimeUtc))) {
    Write-Host "[0/4] Generating Windows icon & resource .syso..."
    & go -C $srcDir run .\tools\gen_syso.go
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}

if (-not $SkipFrontend) {
    Write-Host "[1/4] Building frontend (Vite + React + TS)..."
    if (-not (Test-Path -LiteralPath (Join-Path $frontendDir "node_modules"))) {
        & npm.cmd --prefix $frontendDir ci
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    }
    & npm.cmd --prefix $frontendDir run build
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}

if (-not $SkipTests) {
    Write-Host "[2/4] Running Go vet & offline unit tests..."
    & go -C $srcDir vet ./...
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    & go -C $srcDir test -v ./...
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}

Write-Host "[3/4] Compiling PixelTunnel_v4.exe (Wails v2, CGO_ENABLED=0, windowsgui)..."
& go -C $srcDir build -tags production -buildvcs=false -trimpath -ldflags="-s -w -H=windowsgui" -o $outExe .
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

$hash = (Get-FileHash -LiteralPath $outExe -Algorithm SHA256).Hash.ToLowerInvariant()
$sumsPath = Join-Path $distDir "SHA256SUMS.txt"
[System.IO.File]::WriteAllText($sumsPath, "$hash  PixelTunnel_v4.exe`n", (New-Object System.Text.UTF8Encoding($false)))

Write-Host "[4/4] Running isolated --selftest..."
$proc = Start-Process -FilePath $outExe -ArgumentList "--selftest" -NoNewWindow -Wait -PassThru
if ($proc.ExitCode -ne 0) { exit $proc.ExitCode }

Write-Host "OK: $outExe ($((Get-Item -LiteralPath $outExe).Length) bytes) SHA256=$hash"
