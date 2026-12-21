<p align="center">
  <a href="https://keenfolk1-lgtm.github.io/antigravity-unlocker/">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="docs/banner-dark.svg" />
      <source media="(prefers-color-scheme: light)" srcset="docs/banner-light.svg" />
      <img src="docs/banner-dark.svg" alt="PixelTunnel v4.2 — Open-Source Unlocker for Antigravity IDE, Cursor, and AI Tools" width="100%" />
    </picture>
  </a>
</p>

<p align="center">
  <a href="https://github.com/keenfolk1-lgtm/antigravity-unlocker/releases/latest"><img src="https://img.shields.io/github/v/release/keenfolk1-lgtm/antigravity-unlocker?label=release&color=047857&style=flat-square" alt="Release" /></a>
  <a href="https://github.com/keenfolk1-lgtm/antigravity-unlocker/actions/workflows/build.yml"><img src="https://img.shields.io/github/actions/workflow/status/keenfolk1-lgtm/antigravity-unlocker/build.yml?label=CI&style=flat-square" alt="CI" /></a>
  <a href="https://github.com/keenfolk1-lgtm/antigravity-unlocker/releases/latest"><img src="https://img.shields.io/badge/platform-Windows%20%7C%20macOS%20%7C%20Linux-1D4ED8?style=flat-square" alt="Platforms" /></a>
  <a href="src/go.mod"><img src="https://img.shields.io/badge/Go-1.26+-00ADD8?style=flat-square" alt="Go 1.26+" /></a>
  <a href="https://keenfolk1-lgtm.github.io/antigravity-unlocker/"><img src="https://img.shields.io/badge/pages-antigravity--unlocker-141413?style=flat-square" alt="GitHub Pages" /></a>
  <a href="https://pixelstore.space/"><img src="https://img.shields.io/badge/site-pixelstore.space-111827?style=flat-square" alt="Website" /></a>
  <a href="https://t.me/+DLRXwh4-IphlOTFi"><img src="https://img.shields.io/badge/Telegram-PixelTunnel-26A5E4?style=flat-square" alt="Telegram Community" /></a>
</p>

<p align="center">
  <a href="https://github.com/keenfolk1-lgtm/antigravity-unlocker/releases/latest"><strong>Download (v4.4.1)</strong></a>
  &nbsp;&middot;&nbsp;
  <a href="https://keenfolk1-lgtm.github.io/antigravity-unlocker/"><strong>Project Website</strong></a>
  &nbsp;&middot;&nbsp;
  <a href="#quick-start">Quick Start</a>
  &nbsp;&middot;&nbsp;
  <a href="#build-from-source">Build from Source</a>
  &nbsp;&middot;&nbsp;
  <a href="README.md">Русская версия (README.md)</a>
</p>

---

**PixelTunnel v4.4** is a cross-platform open-source split-tunneling proxy and region unlocker for Windows, macOS, and Linux. It routes traffic for AI IDEs, coding CLI agents, and selected websites through a Go Chrome uTLS tunnel while keeping local networks and domestic sites direct.

On Windows, the entire app compiles into a single ~13 MB pure-Go Win32 GDI executable (`PixelTunnel_v4.exe`) with zero runtime dependencies (no .NET Framework, no Node.js, and no WebView2). On macOS and Linux, it runs as a standalone CLI daemon (`HTTP/PAC :17900`, `SOCKS5h :17898`).

> **Interactive Project Website (Smart PAC Inspector & Live Prism):** [keenfolk1-lgtm.github.io/antigravity-unlocker](https://keenfolk1-lgtm.github.io/antigravity-unlocker/)
> **Updates & Support:** [Telegram · PixelTunnel](https://t.me/+DLRXwh4-IphlOTFi) · [pixelstore.space](https://pixelstore.space/)

## Interface

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/ui.png" />
    <source media="(prefers-color-scheme: light)" srcset="docs/ui-light.png" />
    <img src="docs/ui.png" alt="PixelTunnel v4.2 on Windows (pure-Go Win32 GDI + ClearType UI)" width="760" />
  </picture>
  <br />
  <sub>PixelTunnel v4.2 on Windows (automatically switches between Dark Carbon and Warm Paper)</sub>
</p>

<details>
  <summary>Show both themes and Diagnostics 3.0 view</summary>
  <br />
  <table>
    <tr>
      <td align="center" width="33%"><img src="docs/ui.png" alt="PixelTunnel v4.2 dark theme" /><br /><sub>Dark theme (Carbon #0A0A0A)</sub></td>
      <td align="center" width="33%"><img src="docs/ui-light.png" alt="PixelTunnel v4.2 light theme" /><br /><sub>Light theme (Warm Paper #F7F7F5)</sub></td>
      <td align="center" width="33%"><img src="docs/ui-diag.png" alt="PixelTunnel v4.2 diagnostics" /><br /><sub>Diagnostics 3.0 &amp; AutoFix</sub></td>
    </tr>
  </table>
</details>

## Quick Start

### Windows (x64)

1. Download `PixelTunnel_v4.exe` from [GitHub Releases](https://github.com/keenfolk1-lgtm/antigravity-unlocker/releases/latest).
2. Run the executable and click the start button. All AI tools and IDEs work free out of the box with no license key required.
3. Existing v3.1.0 custom domains are imported automatically in read-only mode.

### macOS (Apple Silicon / Intel) and Linux (x64 / ARM64)

```sh
curl -fsSL https://raw.githubusercontent.com/keenfolk1-lgtm/antigravity-unlocker/main/install.sh | sh
```

Common commands:

```sh
pixeltunnel start            # start the tunnel, HTTP/PAC (:17900), and SOCKS5h (:17898)
pixeltunnel status           # show active exit node, transport, and latency
pixeltunnel doctor           # run network, DPI/TSPU, and AI API checks
eval "$(pixeltunnel env)"    # export HTTP_PROXY/HTTPS_PROXY/ALL_PROXY and AG_LS_PROXY for CLI agents
```

## Supported Tools and Errors Fixed

- **Google Antigravity 2.0 / IDE, Google AI Studio, and Gemini CLI:** fixes `Your current account is not eligible`, `User location is not supported for the API use`, `HTTP 403`, Google OAuth2 sign-in timeouts, and MCP registry failures.
- **Coding agents and desktop AI tools:** Cursor, Claude Code, Codex CLI, Windsurf, ChatGPT, Claude, GitHub Copilot, Perplexity, Midjourney, Suno, and ElevenLabs.
- **Telegram Desktop & social apps:** built-in local SOCKS5 proxy (`127.0.0.1:17898`) with one-click Telegram Desktop setup, plus optional routing for Spotify, X, Instagram, LinkedIn, and Canva.
- **16KB DPI/TSPU throttling on Cloudflare:** adaptive PWP-5 switches between `Phantom-TLS` and short chunked `Hydra-16` framing automatically.
- **Coexistence with `Zapret` (`winws.exe`) and `GoodbyeDPI`:** YouTube and Discord stay `DIRECT` by default, and local TLS splitting turns off automatically (`No-Split`) when WinDivert is detected.

## Routing Modes

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/architecture-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="docs/architecture-light.svg" />
    <img src="docs/architecture-dark.svg" alt="PixelTunnel v4.2 Routing Architecture" width="100%" />
  </picture>
</p>

| Mode | Platforms | Scope | Key Highlights |
| --- | --- | --- | --- |
| **Smart PAC** *(default)* | Windows, macOS, Linux | AI APIs, IDEs, Telegram, custom domains | Zero-DNS PAC on `http://127.0.0.1:17900/proxy.pac`, syncs `AG_LS_PROXY` for running Antigravity `language_server` without restart, bypasses LAN & `.ru`/`.рф`/`.su`/`.by` |
| **Smart / Full PC (Wintun TUN)** | Windows 10/11 | Selective AI/IDE or system-wide IPv4 TCP/DNS (LAN bypassed) | Captures CLI tools and child processes that ignore WinINet PAC rules; includes 4-step Wintun self-healing |
| **CLI + WSL2** | macOS, Linux, WSL2 | Terminal & WSL2 bridge | `HTTP/PAC :17900`, `SOCKS5h :17898`, and `eval "$(pixeltunnel env)"` on Unix; binds to `vEthernet (WSL)` (`172.16.0.0/12`) on Windows without exposing `0.0.0.0` |

## What Changed in v4.2

- **Linux CLI, Google Terms Geo Probe & Cross-Platform Updater (v4.2.10):** added native Linux CLI commands (`start`/`stop`/`status`/`doctor`/`env`/`activate`), release binaries for `linux/amd64` and `linux/arm64` with ELF/Mach-O update verification, Google Terms region-block diagnostics, and updated default cluster routing to `FI` (`78.17.144.143`).
- **Smart Selective TUN & «Full PC (VPN)» Toggle (v4.2.9):** added Smart TUN (`FullTUN=false`) with a «Full PC (VPN)» toggle, fixed CLI SNI peeking, and added live DNS cache flushing (`Smart PAC` remains the zero-UAC default on fresh installs).
- **1-Click Antigravity 2.0 IDE Restart & Controlled Updates (v4.2.8):** added a «Restart IDE» action (Home, Diagnostics, system tray) with full Antigravity 2.0 support (`resources\bin\language_server.exe`, `AG_LS_PROXY`, `inexigible_tiers`, `--proxy-server`, `--disable-quic`); replaced silent auto-updates with an interactive «Update available …» banner («Update» / «×») that auto-reconnects (`--connect`) after manual upgrade; fixed Antigravity 2.0 `language_server.log` diagnostics (`CAUSE_IDE_LAUNCHED_BEFORE_TUNNEL`) and TUN UAC relaunch (`-replace`).
- **Dynamic UI Version Badge & Updated Node Pool (v4.2.7):** header version badge and tray tooltip now render `core.AppVersion` (`v4.2.7`) dynamically instead of a hardcoded `v4.2` label, with embedded manifest `embedded_nodes_v3.enc` updated to `v179606023` (`NL`, `AT`, `FI`).
- **Multi-Row Regions, Anti-Drop PWP-5 Stability & Live Node Adoption (v4.2.6):** lifted the 3-region cap in the UI grid (`AUTO`, `NL`, `AT`, `SE`, `FI`); moved `errPWP5SoftDegradation` to a 10s cadence with ACK-progress guards while keeping the last surviving live session open when no healthy alternative is reachable; filtered DNS aliases resolving to degraded IPs, added 36 KB gating for MBB `PWP5-Mux`, `60s`/`90s` plain-HTTP idle deadlines, and automatic Make-Before-Break adoption of faster newly added servers (`ReevaluateManifestUpdate`).
- **Signed Auto-Update & PWP-5 Latency Optimization (v4.2.5):** added signed manifest auto-update via `platform_assets["windows_v4_amd64"]` with streaming SHA-256 and `--selftest` verification, instant `--replace` single-instance handoff, and live Ghost-Bar update status; added EWMA Ping/Pong RTT smoothing (20s periodic Ping), fast parallel `AUTO` TCP pre-race (`450 ms`), and `Phantom-TLS` socket/framer tuning (`TCP_NODELAY`, `256 KB` buffers, reusable scratch buffer).
- **Manifest Race & Anti-Downgrade Hardening (v4.2.4):** fixed the DoH TXT vs full HTTP mirror race in `FetchLatestManifest`, added richness-aware `ManifestDocBetter` selection and atomic cache writes (`os.CreateTemp` under `manifestPersistMu`), and updated the Windows app icon and embedded manifest `embedded_nodes_v3.enc` (`v179606017` with explicit `NL`/`AT` regions in `v5_transports`).
- **Live Manifest Hot-Reload (v4.2.3):** background `watchManifestLoop` checks local cache every `15 s` and signed remote manifests every `5 min`, adding new nodes/regions (`GB`, `CH`, `PL`) without restarting or dropping tunnels.
- **Pure-Go Win32 GDI UI (v4.2.0):** replaced Wails v2 + React 19 (`internal/ui/`), dropping binary size from 16.3 MB to ~12 MB and removing Node.js/WebView2 dependencies.
- **ClearType & Windows 11 Tray:** switched UI rendering to ClearType + `Segoe UI Semibold`, dropped conflicting `NIF_GUID`, handled `TaskbarCreated` on explorer restarts, and added automatic icon promotion.
- **Diagnostics 3.0 & `Hydra-16` Stability (v4.2.1–v4.2.2):** 2-probe Ping + `lastRx` watchdog, X-Ray matrix (`CF_ONLY_16KB` vs `FOREIGN_ASN_16KB`), 4-step Wintun driver self-healing, and one-click AutoFix.

[Full version history (v2.1.3 — v4.2.10)](CHANGELOG.md)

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

## Support the Project

All bypass servers and updates are free. If PixelTunnel helps you, you can support VPS hosting costs:

- **Telegram Tribute:** [t.me/tribute/app?startapp=dU4B](https://t.me/tribute/app?startapp=dU4B)
- **Card (MIR):** `2200 1537 7651 3229`
