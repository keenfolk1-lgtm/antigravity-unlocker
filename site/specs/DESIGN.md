# PixelTunnel Website — Design System & Page Specification

> **Design Read:** PixelTunnel (Antigravity Unlocker) — developer-grade open-source split-tunnel proxy & IDE unlocker | `MODE=brand` (high-craft technical product landing, Warp/Linear/Tailscale discipline) | `VARIANCE=6` `DENSITY=6`

## 1. Design Plan & Visual Anchor

1. **Reference Anchor:** PixelTunnel's real native Win32 GDI interface (`docs/ui.png`, `docs/ui-light.png`, `docs/ui-diag.png`) paired with Linear, Warp, and Tailscale engineering restraint. Clean Carbon Dark (`#0A0A0A`) and Warm Paper Light (`#F7F7F5`) surfaces, crisp 1px borders, soft concentric radii matching the native Win32 app, zero decorative SaaS fluff.
2. **Palette:** Strict `90 / 8 / 2` neutral discipline.
   - **Dark Carbon:** bg `#0A0A0A`, surface `#121214`, elevated `#18181B`, ink `#FAFAFA`, muted `#A1A1AA`, active emerald `#34D399` / `#10B981`, transport cyan `#38BDF8`.
   - **Light Warm Paper:** bg `#F7F7F5`, surface `#FFFFFF`, elevated `#EFEFEB`, ink `#111111`, muted `#52524E`, active emerald `#047857`, transport sky/blue `#0369A1`.
3. **Typography:** `Golos Text` (400, 500, 600, 700) for Russian & English UI/editorial copy + `JetBrains Mono` (400, 500, 600) for domains, ports, hashes, CLI, and protocol labels. Tight display tracking (`-0.03em`), comfortable body measure (`58ch–68ch`), `tabular-nums` on every metric, port, latency, and binary size.
4. **Layout:** Single focal point per viewport, asymmetric 12-column grid (`max-width: 1280px`), real interactive product demos (`Stageshow`) in Hero and Bento, followed by live protocol/PAC engineering tools, native Win32 plates, installation/verification, changelog, FAQ, and closing download banner.

---

## 2. Theme Architecture & Light-Theme Contrast Bug Fix

### Root Cause of Previous Regression
The legacy stylesheet combined `:root` light-dark tokens with `@supports (color: light-dark(...))` while mutating `data-theme` and `<meta name="color-scheme">` separately. When toggled into Light Theme in certain browser states or button overrides, button backgrounds washed out to flat `#8C8C8C` gray with low contrast.

### Mandatory Fix
- **Never use `light-dark()`** for component or CTA tokens.
- Drive themes strictly via explicit attribute selectors on `<html>`:
  - `:root, :root[data-theme="dark"]` (default Carbon Dark, or resolved before first paint from `localStorage['pt-theme']` / `prefers-color-scheme`)
  - `:root[data-theme="light"]` (Warm Paper Light)
- Keep `color-scheme: dark` on `[data-theme="dark"]` and `color-scheme: light` on `[data-theme="light"]` so native scrollbars, inputs, and form controls match with zero flash.
- **Explicit Light Theme Button Rules (WCAG AAA/AA enforced):**
  - **Primary CTA (`.btn-primary`)**: background `#111111`, text `#FFFFFF`, border `1px solid #111111` (contrast ratio **18.8:1**; hover `#242422`).
  - **Secondary CTA / Header Controls (`.btn-secondary`, `.ctrl-btn`)**: background `#FFFFFF`, text `#111111`, border `1px solid #C9C9C0`, subtle bottom shadow `0 1px 2px rgba(17, 17, 17, 0.05)` (contrast ratio **18.8:1**; hover `#F0F0EC`, border `#A8A89E`).
  - **Never use `#8C8C8C`, `#888888`, or muted gray fills on interactive buttons in either theme.**

---

## 3. Exact CSS Custom Properties (`tokens.css`)

```css
:root,
:root[data-theme="dark"] {
  color-scheme: dark;

  /* Surfaces */
  --bg: #0A0A0A;
  --bg-subtle: #0F0F11;
  --surface: #121214;
  --surface-elevated: #18181B;
  --surface-hover: #1E1E22;
  --well: #09090B;
  --chamber: #070708;

  /* Borders */
  --border: #232327;
  --border-strong: #34343B;
  --border-subtle: #1A1A1E;

  /* Ink / Text */
  --ink: #FAFAFA;
  --ink-secondary: #D4D4D8;
  --muted: #A1A1AA;
  --faint: #787882;

  /* Primary CTA (High-contrast inverted ink) */
  --cta-bg: #FAFAFA;
  --cta-bg-hover: #E8E8E4;
  --cta-ink: #0A0A0A;
  --cta-meta-bg: rgba(10, 10, 10, 0.10);

  /* Semantic Accents */
  --ok: #34D399;
  --ok-solid: #10B981;
  --ok-soft: rgba(16, 185, 129, 0.12);
  --ok-border: rgba(52, 211, 153, 0.30);

  --accent: #38BDF8;
  --accent-solid: #0EA5E9;
  --accent-soft: rgba(56, 189, 248, 0.12);
  --accent-border: rgba(56, 189, 248, 0.32);

  --warn: #FBBF24;
  --warn-soft: rgba(251, 191, 36, 0.12);
  --warn-border: rgba(251, 191, 36, 0.32);

  --danger: #F87171;
  --danger-soft: rgba(248, 113, 113, 0.12);
  --danger-border: rgba(248, 113, 113, 0.32);

  /* Depth & Browser Chrome */
  --shadow-card: 0 1px 2px rgba(0, 0, 0, 0.45), 0 12px 32px -12px rgba(0, 0, 0, 0.65);
  --shadow-modal: 0 24px 64px -16px rgba(0, 0, 0, 0.82);
  --shadow-ctrl: inset 0 1px 0 rgba(255, 255, 255, 0.05);
  --focus-ring: #38BDF8;
  --selection-bg: rgba(56, 189, 248, 0.25);
  --selection-ink: #FAFAFA;
  --header-bg: rgba(10, 10, 10, 0.84);
}

:root[data-theme="light"] {
  color-scheme: light;

  /* Surfaces (Warm Paper matching native ui-light.png) */
  --bg: #F7F7F5;
  --bg-subtle: #F1F1ED;
  --surface: #FFFFFF;
  --surface-elevated: #FFFFFF;
  --surface-hover: #EFEFEB;
  --well: #F2F2EE;
  --chamber: #EDEDEA;

  /* Borders */
  --border: #E2E2DA;
  --border-strong: #C6C6BC;
  --border-subtle: #ECECE5;

  /* Ink / Text */
  --ink: #111111;
  --ink-secondary: #2B2B28;
  --muted: #555550;
  --faint: #6B6B64;

  /* Primary CTA (Deep ink #111111 + #FFFFFF = 18.8:1 contrast) */
  --cta-bg: #111111;
  --cta-bg-hover: #262624;
  --cta-ink: #FFFFFF;
  --cta-meta-bg: rgba(255, 255, 255, 0.16);

  /* Semantic Accents (WCAG AA >= 4.5:1 on both #FFFFFF and #F7F7F5) */
  --ok: #047857;
  --ok-solid: #059669;
  --ok-soft: #ECFDF5;
  --ok-border: #A7F3D0;

  --accent: #0369A1;
  --accent-solid: #0284C7;
  --accent-soft: #F0F9FF;
  --accent-border: #BAE6FD;

  --warn: #B45309;
  --warn-soft: #FFFBEB;
  --warn-border: #FDE68A;

  --danger: #B91C1C;
  --danger-soft: #FEF2F2;
  --danger-border: #FECACA;

  /* Depth & Browser Chrome */
  --shadow-card: 0 1px 2px rgba(17, 17, 17, 0.04), 0 12px 28px -12px rgba(17, 17, 17, 0.09);
  --shadow-modal: 0 24px 60px -16px rgba(17, 17, 17, 0.22);
  --shadow-ctrl: 0 1px 2px rgba(17, 17, 17, 0.05);
  --focus-ring: #0369A1;
  --selection-bg: rgba(3, 105, 161, 0.16);
  --selection-ink: #111111;
  --header-bg: rgba(247, 247, 245, 0.88);
}
```

### Layout, Radius & Motion Tokens (`:root`)

```css
:root {
  --font-sans: 'Golos Text', -apple-system, BlinkMacSystemFont, 'Segoe UI', system-ui, sans-serif;
  --font-mono: 'JetBrains Mono', 'Cascadia Mono', Consolas, monospace;

  --container-max: 1280px;
  --gutter: clamp(20px, 3vw, 32px);
  --nav-h: 60px;

  /* Concentric Radii (outer -> inner -> control -> chip) */
  --radius-card: 16px;
  --radius-panel: 12px;
  --radius-ctrl: 8px;
  --radius-chip: 6px;
  --radius-pill: 9999px;

  /* Motion (Compositor-only: transform & opacity) */
  --ease-out: cubic-bezier(0.23, 1, 0.32, 1);
  --dur-fast: 150ms;
  --dur-ui: 220ms;
  --dur-enter: 280ms;
}
```

### Alignment Contract for `@stageshow-dev`
- `HeroDemo`, `DiagnosticsDemo`, and `SplitTunnelDemo` accept `{ theme: 'dark' | 'light'; lang: 'ru' | 'en' }`.
- In `theme="dark"`, align demo window chrome with `#0A0A0A` canvas / `#121214` card / `#232327` border / `#10B981` active emerald / `#38BDF8` PWP-5 cyan / `#F87171` error red.
- In `theme="light"`, align demo window chrome with `#F7F7F5` canvas / `#FFFFFF` card / `#D8D8D0` border / `#111111` ink / `#047857` active emerald / `#0369A1` PWP-5 blue / `#B91C1C` error red.
- Container cards housing Stageshow demos use `border-radius: var(--radius-card)` (`16px`) and `overflow: hidden` so hard-cropped Stageshow edges sit flush with zero floating boxes on plates.

---

## 4. Typography, Anti-Slop & Russian Hygiene Rules

- **Type Scale:**
  - `H1`: `clamp(2.125rem, 1.4rem + 2.5vw, 3.375rem)`, weight `700`, line-height `1.07`, letter-spacing `-0.03em`, `text-wrap: balance`.
  - `H2`: `clamp(1.5rem, 1.15rem + 1.4vw, 2.25rem)`, weight `600`, line-height `1.15`, letter-spacing `-0.025em`, `text-wrap: balance`.
  - `H3`: `clamp(1.0625rem, 1rem + 0.3vw, 1.25rem)`, weight `600`, line-height `1.3`, letter-spacing `-0.015em`.
  - Body: `clamp(0.9375rem, 0.91rem + 0.15vw, 1.025rem)`, line-height `1.6`, measure `<= 66ch`, `text-wrap: pretty`.
  - Mono / technical data: `0.8125rem–0.875rem`, `font-variant-numeric: tabular-nums`, `white-space: nowrap` on metrics, ports, version pills, and file sizes.
- **Anti-Slop Bans (Strictly Enforced):**
  - **ZERO ALL-CAPS middle-dot eyebrows** (`"GO 1.26 · WIN32 GDI · БЕЗ КЛЮЧА · OPEN SOURCE"`, `"01 · АРХИТЕКТУРА"`). Use clean sentence-case plain text labels (`13px`, `font-weight: 500`, `color: var(--accent)`) or let the H2 stand directly.
  - **ZERO pervasive `01 / 02 / 03 / 04 / 05` numbering** on header nav links, spec metrics, feature cards, interface tabs, OS install tabs, or changelog items. (Numbered steps are allowed ONLY inside an actual sequential instruction list or the 6-step `FindProxyForURL` execution trace where order is semantic!)
  - **ZERO `'→'` arrows appended to button labels.** Use a clean Lucide icon (`Download`, `ExternalLink`, `ShieldCheck`, `Terminal`, etc.) where helpful.
  - **ZERO purple/cyan neon halos, decorative blur orbs, gradient text, or nested card-in-card clutter.**
  - **ZERO AI copy tells:** no `"it's not X, it's Y"`, no repeated negation lists across sections, no em-dashes in short headlines or subheads.
- **Cyrillic Typography Hygiene:**
  - Sentence case across all Russian headings, nav items, tabs, chips, and buttons.
  - Non-breaking spaces (`\u00A0`) bind short Russian prepositions and conjunctions (`в`, `на`, `с`, `к`, `о`, `по`, `из`, `до`, `от`, `и`, `а`, `у`, `за`, `не`, `при`, `для`, `без`) to the next word in `H1`–`H3` and lead paragraphs. All strings in `site/src/data/content.ts` already include `\u00A0`.

---

## 5. Exact Page Architecture (9 Sections)

```text
+-------------------------------------------------------------------------+
| 1. STICKY HEADER                                                        |
| [Avatar] PixelTunnel [v4.2.8]   Features Routing Interface Install FAQ  |
|                                 [Search Ctrl+K] [EN/RU] [Theme] [GitHub]|
+-------------------------------------------------------------------------+
| 2. HERO (Asymmetric 2-col: Left Copy + CTA + Trust | Right HeroDemo)    |
| H1 Outcome headline                                  +----------------+ |
| Concise 1-2 sentence lead                            | Stageshow      | |
| [Download PixelTunnel_v4.exe 12.5 MB] [macOS/Linux]  | HeroDemo       | |
| [Free & no key] [Open-source Go] [SHA-256 copy]      | (680x400)      | |
| "SmartScreen warning? How to verify" -> #install     +----------------+ |
+-------------------------------------------------------------------------+
| 3. COMPACT SPEC STRIP (4 borderless hairline metrics, unnumbered)       |
| 12.5 MB Win32 GDI  |  0% idle CPU  |  :17890 / :17891  |  ECDSA P-256   |
+-------------------------------------------------------------------------+
| 4. PROBLEM & CAPABILITIES BENTO (#features)                             |
| [Stageshow DiagnosticsDemo]        [Stageshow SplitTunnelDemo]          |
| [Indexed Error Strings Card]       [12 Supported Apps & Tools Grid]     |
+-------------------------------------------------------------------------+
| 5. ARCHITECTURE & PWP-5 TRANSPORT (#transport)                          |
| [Interactive PWP-5 / Hydra-16 2400B]  [Live ASCII-Prism Refraction Bench|
| [AG_LS_PROXY & No-Split]  [WSL2 & Telegram :17891]  [Signed PTM3]       |
+-------------------------------------------------------------------------+
| 6. SMART PAC ROUTING INSPECTOR (#routing)                               |
| [Zero-DNS Domain Tester + Chips + SVG Flow + 6-Step Trace]              |
| [Smart PAC (Default) vs Wintun TUN Comparison]                          |
+-------------------------------------------------------------------------+
| 7. NATIVE WIN32 INTERFACE SHOWCASE (#interface)                         |
| [Dark Carbon | Warm Paper | Diagnostics 3.0] -> [Real PNG + 1:1 Zoom]   |
+-------------------------------------------------------------------------+
| 8. INSTALL, CLI & VERIFICATION (#install)                               |
| [Windows x64 | macOS & Linux | CLI & WSL2 | Build from source]          |
| + Prominent SmartScreen & SHA-256 Verification Card (#install-verify)   |
+-------------------------------------------------------------------------+
| 9. RELEASE HIGHLIGHTS (v4.2.8) + FAQ (#faq) + FINAL CTA + FOOTER        |
+-------------------------------------------------------------------------+
```

### Section-by-Section Specification

#### 1. Sticky Header (`Header.tsx`)
- Height: `60px` desktop, sticky `top: 0`, `backdrop-filter: blur(12px)`, `background: var(--header-bg)`, bottom `1px solid var(--border)`.
- Left: `./avatar.png` (`24x24`, `border-radius: 6px`), `PixelTunnel` brand wordmark, live version pill (`v4.2.8`, updated from GitHub API).
- Center: Clean unnumbered nav links (`Features`, `Routing`, `Interface`, `Install`, `FAQ`) with subtle active highlight (`aria-current="location"`). No `01..05` prefixes.
- Right:
  - Search button (`Search` + `<kbd>Ctrl+K</kbd>` / `<kbd>⌘K</kbd>`), opens `CommandPalette`.
  - Language toggle (`EN` when in RU, `RU` when in EN) with localized `aria-label`.
  - Theme toggle (Sun/Moon icon, swaps Dark Carbon / Warm Paper) with localized `aria-label`.
  - GitHub link (`GitHub` + icon, external).
- Mobile (`< 1024px`): compact horizontal scrollable sub-nav strip with `>= 44px` touch targets, no index numbers, zero overflow.

#### 2. Hero (`HeroSection.tsx`)
- Generous breathing room: `padding-block: clamp(40px, 5vw, 72px)`.
- Desktop 2-column grid (`grid-template-columns: minmax(0, 1.02fr) minmax(0, 1.12fr)`, `gap: clamp(28px, 3.5vw, 48px)`, `align-items: center`).
- **Left Column:**
  - Clean sentence-case context pill (optional subtle status badge, e.g. `Open-source Go · Windows, macOS, Linux`? NO — avoid middle dots! Use a simple clean badge: `Open-source Go 1.26` or omit eyebrow altogether and go straight into H1 with a clean version/platform caption. Keeping just a minimal subtle status tag `Open-source Go 1.26` with an emerald dot is clean and non-slop).
  - **H1:** Outcome-first, crisp, 2–3 lines max.
    - RU: `Запустите Antigravity IDE и\u00A0AI-инструменты без\u00A0региональных блокировок`
    - EN: `Run Antigravity IDE and AI tools without region blocks`
  - **Lead:** 1–2 crisp sentences explaining Smart PAC selective routing (AI/IDE through tunnel, domestic banks/LAN direct) + single binary size hydrated dynamically.
  - **CTA Row:**
    - Primary CTA (`#hero-download-btn`, `.btn-primary`): Download icon + `Скачать PixelTunnel_v4.exe` / `Download PixelTunnel_v4.exe` + dynamic size chip (`12,5 МБ` / `12.5 MB` — single source of truth from GitHub API!).
    - Secondary CTA (`.btn-secondary`): `macOS и Linux` / `macOS & Linux` (jumps smoothly/instantly to `#install` and switches active tab to `unix`).
  - **Inline Trust & Verification Strip (directly below CTA row):**
    - Structured, scannable row (`margin-top: 18px`, `padding-top: 16px`, `border-top: 1px solid var(--border-subtle)`):
      1. `Бесплатно и без ключа` / `Free, no license key` (Check icon)
      2. `Открытый код на Go` / `Open-source Go` (links to GitHub `src/`)
      3. Interactive **Copyable SHA-256 Pill**: `SHA-256: dd1d2da6a9fd…` button (one click copies full 64-char hash, shows `Скопировано` / `Copied` feedback + link to `SHA256SUMS.txt`).
      4. Inline jump link: `Предупреждение SmartScreen? Как проверить` / `SmartScreen warning? How to verify` -> jumps to `#install-verify` and activates the `Windows x64` tab.
- **Right Column:**
  - `@stageshow-dev`'s `<HeroDemo theme={theme} lang={lang} />` mounted cleanly inside a flush `border-radius: var(--radius-card)` frame (`1px solid var(--border)`). Zero competing sidebars or extra overlays.

#### 3. Compact Spec Strip (`SpecStrip.tsx`)
- Full-width subtle band (`background: var(--bg-subtle)`, top & bottom `1px solid var(--border)`).
- 4-column hairline-divided grid (`grid-template-columns: repeat(4, minmax(0, 1fr))` desktop, `2x2` tablet, `1col` mobile), **zero `01..04` numbering**:
  1. Dynamic binary size (exact same `sizeFormatted` as Hero CTA!) — label: `Win32 GDI бинарник` / `Win32 GDI binary`, sub: `Чистый Go 1.26, без WebView2` / `Pure Go 1.26, no WebView2`
  2. `0%` — label: `Нагрузка CPU в простое` / `Idle CPU usage`, sub: `Пауза анимаций в фоне` / `Animations pause when minimized`
  3. `:17890 / :17891` — label: `Zero-DNS PAC и SOCKS5` / `Zero-DNS PAC & SOCKS5`, sub: `Без вызовов dnsResolve()` / `Zero dnsResolve() calls`
  4. `ECDSA P-256` — label: `Подписанный манифест PTM3` / `Signed PTM3 manifest`, sub: `Обновление узлов раз в 5 мин` / `Hot-reloads nodes every 5 min`

#### 4. Problem & Capabilities Bento (`CapabilitiesBento.tsx`, `#features`)
- **Section Header:** Sentence-case H2 + concise lead (no `01 ·` kicker).
- **Row 1 (2-col Bento, equal height on desktop, stacked on mobile):**
  - Left Card: Title + 1-line explanation + flush mount of `<DiagnosticsDemo theme={theme} lang={lang} />` (Diagnostics 3.0 X-Ray & AutoFix resolving 16 KB TLS stall).
  - Right Card: Title + 1-line explanation + flush mount of `<SplitTunnelDemo theme={theme} lang={lang} />` (Smart PAC routing Russian banks DIRECT alongside Antigravity/Claude PROXY).
- **Row 2 (2-col Asymmetric Bento `5fr / 7fr`):**
  - Left Card — **Exact Indexed Error Strings**: renders the verbatim error strings developers search for (`Your current account is not eligible`, `User location is not supported for the API use`, `HTTP 403`, `OAuth2 callback timeout`, `16KB TLS stall`) in crisp monospace rows with subtle danger/resolved semantics.
  - Right Card — **12 Supported Apps & Tools**: clean 3×4 (2×6 mobile) compact grid of the 12 real supported platforms (`Antigravity 2.0 / IDE`, `Google AI Studio`, `Gemini CLI`, `Cursor`, `Claude Code`, `Codex CLI`, `Windsurf`, `ChatGPT & Claude`, `GitHub Copilot`, `Perplexity`, `Telegram Desktop`, `Spotify / X / Canva`).

#### 5. Architecture & PWP-5 Transport (`TransportAndPrism.tsx`, `#transport`)
- **Section Header:** H2 focused on adaptive transport against 16 KB DPI throttling and zero-restart IDE integration.
- **Row 1 (2-col Workbench `7fr / 5fr`):**
  - Left Panel: **Interactive PWP-5 / Hydra-16 Visualizer** (`Phantom-TLS` Chrome uTLS vs `Hydra-16` 2400 B shard lanes crossing the 16 KB TSPU boundary) with accessible tab toggle, canvas animation (respecting `prefers-reduced-motion`), and concise spec bullets (2-probe Ping + `lastRx` watchdog, Zapret `winws.exe` / WinDivert `No-Split` auto-detection, session isolation).
  - Right Panel: **Interactive ASCII-Prism Packet Refraction Bench** (`src/internal/ui/prism.go` live 45×13 2×2 AA canvas simulation, state buttons `Connected` / `Probing` / `Idle`, Play/Pause toggle, click-to-refract ripple impulse, `:17890` / `:17891` status readout). Purposefully framed here as the live packet refraction visualizer from the Go engine.
- **Row 2 (3-column Feature Cards, unnumbered):**
  1. `AG_LS_PROXY` zero-restart Antigravity IDE hook & WinINet restoration + Zapret `No-Split`.
  2. Local SOCKS5 (`127.0.0.1:17891`) 1-click Telegram Desktop setup & isolated WSL2 bridge (`vEthernet (WSL)` `172.16.0.0/12`, never `0.0.0.0`).
  3. Signed `PTM3` manifest (`nodes_v3.enc`) verified via ECDSA P-256 with anti-rollback checks and 5-minute hot reload.

#### 6. Smart PAC Routing Inspector (`SmartPacInspector.tsx`, `#routing`)
- **Section Header:** H2 + subtitle referencing `src/internal/pac/pac.go` and `domains.go`.
- **Layout:** 2-column grid (`7fr / 5fr`).
- **Left Panel (Interactive Zero-DNS Smart PAC Workbench):**
  - Input field + `Evaluate` / `Проверить` button (`http://127.0.0.1:17890/proxy.pac` badge).
  - Quick test chips (`antigravity.google`, `accounts.youtube.com`, `generativelanguage.googleapis.com`, `api.anthropic.com`, `cursor.sh`, `gosuslugi.ru`, `sberbank.ru`, `youtube.com`, `discord.com`, `192.168.1.1`).
  - Live SVG routing conduit (`CLIENT -> PAC :17890 -> PROXY · PWP-5 | DIRECT · ISP`), verdict pill, literal return string (`"PROXY 127.0.0.1:17890; SOCKS5 127.0.0.1:17891"` or `"DIRECT"`).
  - 6-step `FindProxyForURL` precedence trace (steps 1–6 highlighted on match, plus human-readable match explanation).
- **Right Column (Mode Comparison — 2 stacked cards):**
  - **Smart PAC** (`По умолчанию` / `Default` badge): Selective routing for AI/IDEs/registries (`npm`, `pypi`, `ghcr.io`), domestic sites/YouTube/Discord direct, Telegram via SOCKS5. Spec row: `:17890`, `:17891`, `AG_LS_PROXY`.
  - **Wintun TUN** (`L3 Driver` badge): Virtual adapter for CLI tools & child processes ignoring WinINet PAC, LAN bypass, 4-step self-healing on Windows 10/11. Spec row: `IPv4 TCP / DNS`, `LAN Bypass`, `4-Step Self-Heal`.

#### 7. Native Win32 Interface Showcase (`InterfaceShowcase.tsx`, `#interface`)
- **Layout:** `4fr / 8fr` spread.
- **Left Rail:** H2 + subtitle mentioning v4.2 rewrite from Wails/React to pure Go + Win32 GDI with ClearType (file size dropped from `16.3 MB` to current live `{size}`), clean unnumbered 3-tab vertical switcher (`Dark Carbon`, `Warm Paper`, `Diagnostics 3.0`), runtime colophon (`Win32 GDI + ClearType`, `0 MB Node.js / WebView2`).
- **Right Stage:** Real PNG (`./ui.png`, `./ui-light.png`, `./ui-diag.png`, `720x492`) framed cleanly with 1:1 inspect button (`Maximize2` icon) opening a native `<dialog>` Lightbox modal that closes reliably on `Escape`, backdrop click, or close button.

#### 8. Install, CLI & Verification (`InstallSection.tsx`, `#install`)
- **Layout:** Clean horizontal or split 4-tab switcher (unnumbered: `Windows x64`, `macOS & Linux`, `CLI & WSL2`, `Build from source`).
- **Tab 1 — `Windows x64`:**
  - 3 numbered steps (download `PixelTunnel_v4.exe`, run & click Start Tunnel, verify hash in PowerShell).
  - Copyable PowerShell `Get-FileHash .\PixelTunnel_v4.exe -Algorithm SHA256` block + live expected SHA-256 readout (hydrated from GitHub API `asset.digest` when available, fallback to `v4.2.8` hash).
  - **Dedicated SmartScreen & Verification Card (`id="install-verify"`):** Calm, transparent engineering card explaining why unsigned open-source Go `.exe` triggers Windows SmartScreen, with 3 direct verification actions: compare SHA-256 against `SHA256SUMS.txt`, inspect `src/` on GitHub, or compile locally with `build.ps1`.
- **Tab 2 — `macOS & Linux`:** One-liner `curl -fsSL ... | sh` + 4 CLI commands (`start`, `status`, `doctor`, `eval "$(pixeltunnel env)"`), each with copy buttons.
- **Tab 3 — `CLI & WSL2`:** PowerShell proxy env vars (`HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`) + WSL2 `vEthernet (WSL)` `172.16.0.0/12` isolation note.
- **Tab 4 — `Build from source`:** Go `1.26+` (`CGO_ENABLED=0`) `build.ps1` + sandboxed `go test` commands.

#### 9. Release Highlights (`v4.2.8`), FAQ (`#faq`), Final Download CTA & Footer
- **Release Highlights (`ReleaseHighlights.tsx`):** Clean `3fr / 9fr` layout highlighting the 3 verified `v4.2.8` updates (no `01/02/03` numbers; crisp bullet/accent markers) + link to full `CHANGELOG.md`.
- **FAQ (`FaqSection.tsx`, `#faq`):** `4fr / 8fr` layout with accessible `<details>/<summary>` accordions (first item open by default), covering keys/free servers, Zapret/GoodbyeDPI coexistence, Windows SmartScreen, ECDSA P-256 manifest & open source, and supporting free servers (with Donate link).
- **Final Download CTA Banner (`FinalCta.tsx`):** Focused closing surface with concise outcome reminder, Primary Download button (exact same live `{size}` as Hero!), Secondary `macOS & Linux` button, and direct `SHA256SUMS.txt` / GitHub Releases links.
- **Footer (`Footer.tsx`):** Compact single-row bar with `./avatar.png`, brand caption, and 5 links (`GitHub`, `Releases`, `Telegram`, `pixelstore.space`, `Donate`).

---

## 6. Interaction, Motion & Accessibility Requirements

1. **Command Palette (`CommandPalette.tsx`):**
   - Opens via Header button, `Ctrl+K` / `⌘K`, or `/` (when not typing in an input).
   - **MUST close reliably on `Escape`**, backdrop click, and close button, returning focus to the previously focused trigger.
   - Instant section jumps (`scrollIntoView({ behavior: 'auto' })` or `window.scrollTo({ top, behavior: 'auto' })`) — never sluggish 700ms rAF glides.
   - Live Smart PAC evaluation when typing any domain or IP.
2. **Reduced Motion & Performance:**
   - Wrap all hover transforms in `@media (hover: hover) and (pointer: fine)`.
   - Honor `@media (prefers-reduced-motion: reduce)` across CSS transitions, Canvas loops (render static poster frame), and Stageshow demos.
   - Animate only `transform` and `opacity`; never `transition: all`, `width`, or `height`.
3. **Mobile (`390×844`):**
   - Zero horizontal overflow (`scrollWidth <= clientWidth`).
   - All buttons, nav links, tabs, chips, and accordions `>= 44px` hit height.
   - Code blocks scroll cleanly inside their own container (`overflow-x: auto; max-width: 100%`) without pushing page width.
4. **Single Source of Truth for Release Data:**
   - `githubRelease.ts` fetches `https://api.github.com/repos/keenfolk1-lgtm/antigravity-unlocker/releases/latest` once on mount and stores `{ version, sizeMbRaw, downloadUrl, sha256 }` in React state (initialized from `RELEASE_CONFIG.fallback`).
   - Every visible size string on the page reads `formatBinarySize(release.sizeMbRaw, lang)` — guaranteeing zero mismatch (e.g., never `12,5 МБ` in one place and `12,6 МБ` in another).
