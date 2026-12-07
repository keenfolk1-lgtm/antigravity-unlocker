<p align="center">
  <img src="docs/avatar.png" alt="PixelTunnel" width="68" />
</p>

# PixelTunnel v4.2: Open-Source Region Unlocker for Antigravity IDE, Cursor, Claude Code, and AI Studio

[![Release](https://img.shields.io/github/v/release/keenfolk1-lgtm/antigravity-unlocker?label=release&color=2ea44f)](https://github.com/keenfolk1-lgtm/antigravity-unlocker/releases/latest)
[![CI](https://github.com/keenfolk1-lgtm/antigravity-unlocker/actions/workflows/build.yml/badge.svg)](https://github.com/keenfolk1-lgtm/antigravity-unlocker/actions/workflows/build.yml)
[![Platforms](https://img.shields.io/badge/platform-Windows%20%7C%20macOS%20%7C%20Linux-blue)](https://github.com/keenfolk1-lgtm/antigravity-unlocker/releases/latest)
[![Go](https://img.shields.io/badge/Go-1.26+-00ADD8)](src/go.mod)
[![Telegram Channel](https://img.shields.io/badge/Telegram-@pixel__antigravity__fix-26A5E4)](https://t.me/pixel_antigravity_fix)

[Русская версия (README.md)](README.md)

PixelTunnel is a cross-platform split-tunneling proxy and region unlocker for Windows, macOS, and Linux. It routes traffic for AI IDEs, coding CLI agents, and selected websites through a Go Chrome uTLS tunnel while keeping local networks and domestic sites direct.

On Windows, the entire app compiles into a single ~12 MB pure-Go Win32 executable (`PixelTunnel_v4.exe`) with zero runtime dependencies (no .NET Framework, no Node.js, and no WebView2). On macOS and Linux, it runs as a CLI daemon with a local web UI.

- Latest build: [GitHub Releases (v4.2.2)](https://github.com/keenfolk1-lgtm/antigravity-unlocker/releases/latest)
- Telegram updates and support: [t.me/pixel_antigravity_fix](https://t.me/pixel_antigravity_fix)
- Project page: [pixelstore.space](https://pixelstore.space/)
- Donate to keep free servers running: [ai.pixelstore.space/donate](https://ai.pixelstore.space/donate)

<p align="center">
  <img src="docs/ui.png" alt="PixelTunnel v4.2 dark theme UI" width="760" />
  <br />
  <sub>PixelTunnel v4.2 on Windows (pure-Go Win32 GDI + ClearType UI)</sub>
</p>

<table>
  <tr>
    <td align="center" width="50%"><img src="docs/ui-light.png" alt="PixelTunnel v4.2 light theme" /><br /><sub>Light theme</sub></td>
    <td align="center" width="50%"><img src="docs/ui-diag.png" alt="PixelTunnel v4.2 diagnostics" /><br /><sub>Diagnostics view with per-service probes</sub></td>
  </tr>
</table>

## Quick Start

### Windows (x64)

1. Download `PixelTunnel_v4.exe` from [GitHub Releases](https://github.com/keenfolk1-lgtm/antigravity-unlocker/releases/latest).
2. Run the executable and click the start button. Free servers work out of the box with no license key required.
3. Existing v3.1.0 PRO keys and custom domains are imported automatically in read-only mode.

### macOS (Apple Silicon / Intel) and Linux (x64 / ARM64)

```sh
curl -fsSL https://raw.githubusercontent.com/keenfolk1-lgtm/antigravity-unlocker/main/install.sh | sh
```

Common commands:

```sh
pixeltunnel start            # start the tunnel and print local web UI URL http://127.0.0.1:17890/ui?t=...
pixeltunnel status           # show active exit node, transport, and latency
pixeltunnel doctor           # run network, DPI/TSPU, and AI API checks
eval "$(pixeltunnel env)"    # export HTTP_PROXY/HTTPS_PROXY/ALL_PROXY and AG_LS_PROXY for CLI agents
```

## Supported Tools and Errors Fixed

- Region blocks (`Your current account is not eligible`, `User location is not supported for the API use`, `HTTP 403`) and Google OAuth2 sign-in timeouts in Google Antigravity 2.0 / IDE, Google AI Studio, and Gemini CLI.
- Coding agents and desktop AI tools: Cursor, Claude Code, Codex CLI, Windsurf, ChatGPT, Claude, GitHub Copilot, Perplexity, Midjourney, Suno, and ElevenLabs.
- Built-in local SOCKS5 proxy (`127.0.0.1:17891`) with one-click Telegram Desktop setup, plus optional routing for Spotify, X, Instagram, LinkedIn, and Canva.
- 16KB DPI/TSPU throttling on Cloudflare routes via adaptive PWP-5 (`Phantom-TLS` and automatic fallback to `Hydra-16` short chunked connections).
- Coexistence with `Zapret` (`winws.exe`) and `GoodbyeDPI`: YouTube and Discord stay `DIRECT` by default, and local TLS splitting turns off automatically when WinDivert is detected.

## Routing Modes

![PixelTunnel Routing Architecture](docs/architecture.png)

- Smart PAC (default) serves a Zero-DNS PAC script on `http://127.0.0.1:17890/proxy.pac` and updates `AG_LS_PROXY` for Antigravity `language_server` so open IDEs pick up the proxy without restarting. Local networks (`192.168.0.0/16`, `10.0.0.0/8`) and `.ru`/`.рф`/`.su`/`.by` domains bypass the proxy directly.
- Full PC (Wintun TUN) adds an optional L3 Wintun adapter on Windows for apps and CLI tools that ignore Windows WinINet PAC rules (while still keeping local LAN and direct subnets bypassed).

## What Changed in v4.2

- Replaced Wails v2 + React 19 with a native pure-Go Win32 GDI UI (`internal/ui/`), dropping binary size from 16.3 MB to ~12 MB and removing Node.js/WebView2 dependencies.
- Switched UI rendering to ClearType + `Segoe UI Semibold`, removed unused filter bars and manual DPI toggles, and cleaned up status telemetry.
- Added 4-step self-healing for Wintun adapter initialization errors on Windows 10/11.
- Fixed Windows 11 system tray visibility (dropped conflicting `NIF_GUID`, handled `TaskbarCreated` on explorer restarts, added automatic icon promotion on first launch).
- Fixed Linux and macOS `go vet ./...` builds in `internal/core/` and simplified [build.ps1](build.ps1) and [GitHub Actions](.github/workflows/build.yml) to pure Go.

[Full version history (v2.1.3 - v4.2.2)](CHANGELOG.md)

## Build from Source

Windows builds only require **Go 1.26+** (`CGO_ENABLED=0`):

```powershell
powershell -ExecutionPolicy Bypass -File .\build.ps1
```

This runs `go vet ./...`, offline unit tests, compiles `dist\PixelTunnel_v4.exe`, writes `dist\SHA256SUMS.txt`, and executes `--selftest`.

Run Go unit tests on any OS:

```sh
cd src
PIXEL_TEST_LOCAL_SANDBOX=1 go test -v ./...
```
