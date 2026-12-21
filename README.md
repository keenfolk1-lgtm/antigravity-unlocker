<p align="center">
  <a href="https://keenfolk1-lgtm.github.io/antigravity-unlocker/">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="docs/banner-dark.svg" />
      <source media="(prefers-color-scheme: light)" srcset="docs/banner-light.svg" />
      <img src="docs/banner-dark.svg" alt="PixelTunnel v4.2 — Open-Source Unlocker для Antigravity IDE, Cursor и AI-сервисов" width="100%" />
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
  <a href="https://github.com/keenfolk1-lgtm/antigravity-unlocker/releases/latest"><strong>Скачать билд (v4.4.2)</strong></a>
  &nbsp;&middot;&nbsp;
  <a href="https://keenfolk1-lgtm.github.io/antigravity-unlocker/"><strong>Сайт проекта</strong></a>
  &nbsp;&middot;&nbsp;
  <a href="#быстрая-установка">Установка</a>
  &nbsp;&middot;&nbsp;
  <a href="#частые-вопросы">FAQ</a>
  &nbsp;&middot;&nbsp;
  <a href="README_EN.md">English (README_EN.md)</a>
</p>

---

**PixelTunnel v4.4** — бесплатный open-source split-tunneling прокси и region unlocker для Windows, macOS и Linux. Он отправляет через туннель только запросы к AI-инструментам, IDE и выбранным сайтам, оставляя российские сервисы, банки и локальную сеть в прямом подключении (`DIRECT`).

На Windows это один файл `PixelTunnel_v4.exe` (~13 МБ) на чистом Go с нативным интерфейсом Win32 GDI + ClearType: без .NET, без Node.js и без WebView2. На macOS и Linux клиент работает как автономный CLI-сервис (`HTTP/PAC :17900`, `SOCKS5h :17898`).

> **Страница проекта с интерактивным инспектором маршрутов Smart PAC:** [keenfolk1-lgtm.github.io/antigravity-unlocker](https://keenfolk1-lgtm.github.io/antigravity-unlocker/)
> **Поддержка и обновления:** [Telegram · PixelTunnel](https://t.me/+DLRXwh4-IphlOTFi) · [Статус на pixelstore.space](https://pixelstore.space/)

## Интерфейс

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/ui.png" />
    <source media="(prefers-color-scheme: light)" srcset="docs/ui-light.png" />
    <img src="docs/ui.png" alt="Главное окно PixelTunnel v4.2 на Windows (нативный Win32 GDI + ClearType)" width="760" />
  </picture>
  <br />
  <sub>Главное окно PixelTunnel v4.2 на Windows (автоматически адаптируется под тему GitHub)</sub>
</p>

<details>
  <summary>Показать обе темы и экран Диагностики 3.0</summary>
  <br />
  <table>
    <tr>
      <td align="center" width="33%"><img src="docs/ui.png" alt="PixelTunnel v4.2 в тёмной теме" /><br /><sub>Тёмная тема (Carbon #0A0A0A)</sub></td>
      <td align="center" width="33%"><img src="docs/ui-light.png" alt="PixelTunnel v4.2 в светлой теме" /><br /><sub>Светлая тема (Warm Paper #F7F7F5)</sub></td>
      <td align="center" width="33%"><img src="docs/ui-diag.png" alt="Диагностика PixelTunnel v4.2" /><br /><sub>Диагностика 3.0 и AutoFix</sub></td>
    </tr>
  </table>
</details>

## Быстрая установка

### Windows (x64)

1. Скачайте `PixelTunnel_v4.exe` на странице [GitHub Releases](https://github.com/keenfolk1-lgtm/antigravity-unlocker/releases/latest).
2. Запустите файл и нажмите **«Запустить туннель»**. Все AI-сервисы и IDE работают бесплатно без ключей и регистрации.
3. Пользовательские домены из старого профиля v3.1.0 подхватываются в режиме чтения автоматически.

### macOS (Apple Silicon / Intel) и Linux (x64 / ARM64)

Скрипт определяет архитектуру, скачивает бинарник, сверяет `SHA256SUMS.txt` и регистрирует обработчик `pixeltunnel://`:

```sh
curl -fsSL https://raw.githubusercontent.com/keenfolk1-lgtm/antigravity-unlocker/main/install.sh | sh
```

Основные команды:

```sh
pixeltunnel start            # запускает туннель, HTTP/PAC (:17900) и SOCKS5h (:17898)
pixeltunnel status           # показывает активный узел, транспорт и задержку
pixeltunnel doctor           # запускает проверку сети, ТСПУ и доступности AI API
eval "$(pixeltunnel env)"    # задаёт HTTP_PROXY/HTTPS_PROXY/ALL_PROXY и AG_LS_PROXY в текущей оболочке
```

## Какие ошибки и задачи решает

- **Ошибки региона в Google Antigravity 2.0 / IDE, Google AI Studio и Gemini CLI:** `Your current account is not eligible`, `User location is not supported for the API use`, `HTTP 403`, зависания OAuth2-входа и сбои MCP-серверов.
- **IDE, веб-сервисы и терминальные агенты:** Cursor, Claude Code, Codex CLI, Windsurf, ChatGPT, Claude, Copilot, Perplexity, Midjourney, Suno и ElevenLabs без перевода всего системного трафика через зарубежный IP.
- **Telegram Desktop и соцсети:** встроенный локальный SOCKS5-прокси `127.0.0.1:17898` с кнопкой быстрой настройки, а также доступ к Spotify, X, Instagram, LinkedIn и Canva.
- **Борьба с 16 КБ блокировкой ТСПУ на Cloudflare:** адаптивный движок PWP-5 автоматически переключается между `Phantom-TLS` (Chrome uTLS) и `Hydra-16` с разбивкой запросов на мелкие кадры.
- **Совместимость с `Zapret` (`winws.exe`) и `GoodbyeDPI`:** домены YouTube и Discord идут напрямую (`DIRECT`), а при обнаружении WinDivert клиент отключает повторное дробление TLS (`No-Split`).

## Режимы работы и маршрутизация

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/architecture-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="docs/architecture-light.svg" />
    <img src="docs/architecture-dark.svg" alt="Схема маршрутизации PixelTunnel v4.2" width="100%" />
  </picture>
</p>

| Режим | Платформы | Область действия | Ключевые особенности |
| --- | --- | --- | --- |
| **Точечный (Smart PAC)** *(по умолчанию)* | Windows, macOS, Linux | AI-сервисы, IDE, Telegram, свои домены | Zero-DNS PAC на `127.0.0.1:17900/proxy.pac` (без `dnsResolve`), авто-синхронизация `AG_LS_PROXY` для открытой Antigravity IDE, `.ru`/`.рф`/`.su`/`.by` и `192.168.0.0/16` идут напрямую |
| **Точечный / Весь ПК (Wintun TUN)** | Windows 10/11 | Точечно AI/IDE или весь IPv4 TCP/DNS (кроме РФ/LAN) | Для утилит и дочерних процессов, игнорирующих системный PAC; 4-шаговое самовосстановление драйвера Wintun при сбоях инициализации |
| **CLI + WSL2** | macOS, Linux, WSL2 | Терминал и локальная подсеть WSL2 | `HTTP/PAC :17900`, `SOCKS5h :17898` и `eval "$(pixeltunnel env)"` на Unix; на Windows мост для WSL2 автоматически слушает `vEthernet (WSL)` (`172.16.0.0/12`), не открывая порты на `0.0.0.0` |

## Что изменилось в v4.2

- **Linux CLI, гео-диагностика Google Terms и кросс-платформенное обновление (v4.2.10):** реализован полноценный Linux CLI (`start`/`stop`/`status`/`doctor`/`env`/`activate`), кросс-сборка `pixeltunnel-linux-amd64` и `pixeltunnel-linux-arm64` с проверкой ELF при обновлении, проверка реальной геолокации Google Terms в диагностике и перевод узла по умолчанию на `FI` (`78.17.144.143`).
- **Точечный TUN и переключатель «Весь ПК» (v4.2.9):** добавлен режим `Точечный (TUN)` (`FullTUN=false`) с отдельным переключателем «Весь ПК (VPN)», исправлением SNI для CLI-утилит и живым сбросом DNS-кэша (при первом запуске по умолчанию используется `Smart PAC`, без требования UAC).
- **Рестарт Antigravity 2.0 в 1 клик и управляемое обновление (v4.2.8):** добавлена кнопка «Рестарт IDE» (главный экран, диагностика, трей) с поддержкой Antigravity 2.0 (`resources\bin\language_server.exe`, `AG_LS_PROXY`, `inexigible_tiers`, `--proxy-server`, `--disable-quic`); тихое авто-обновление заменено на интерактивную плашку «Доступна версия …» с кнопками «Обновить» / «×» и авто-переподключением (`--connect`); исправлены диагностика `language_server.log` / `CAUSE_IDE_LAUNCHED_BEFORE_TUNNEL` и UAC-перезапуск TUN (`-replace`).
- **Точное отображение версии в интерфейсе и актуальный пул узлов (v4.2.7):** плашка версии в шапке и подсказка трея теперь динамически отображают полную версию `core.AppVersion` (`v4.2.7`), а встроенный манифест `embedded_nodes_v3.enc` обновлён до `v179606023` (`NL`, `AT`, `FI`).
- **Многорядные регионы, анти-обрыв PWP-5 и авто-подхват новых серверов (v4.2.6):** снят лимит в 3 региона в сетке стран выхода (`AUTO`, `NL`, `AT`, `SE`, `FI`); мягкая деградация в PWP-5 переведена на `10 с` цикл с проверкой прогресса ACK и защитой последней живой сессии от закрытия; добавлены фильтрация DNS-алиасов с деградировавшими IP, 36 КБ-гейт MBB `PWP5-Mux`, `60 с`/`90 с` таймауты plain-HTTP long-poll и живой Make-Before-Break переход на новые более быстрые серверы (`ReevaluateManifestUpdate`).
- **Автообновление по подписанному манифесту и оптимизация задержки (v4.2.5):** добавлено автоматическое обновление Windows-клиента через `platform_assets["windows_v4_amd64"]` с проверкой SHA-256 и `--selftest` перед заменой бинарника, мгновенным перехватом экземпляра `--replace` и индикацией прогресса/ошибок в Ghost-Bar; в ядре PWP-5 внедрены EWMA-сглаживание Ping/Pong (периодический Ping каждые `20 с`), быстрая параллельная TCP-гонка `AUTO` (`450 мс`) и тюнинг `Phantom-TLS` (`TCP_NODELAY`, `256 КБ` буферы и переиспользование scratch-буфера).
- **Защита манифеста от гонок и отката (v4.2.4):** исправлена гонка между быстрым компактным ответом DoH TXT и полными HTTP-зеркалами в `FetchLatestManifest`, добавлены `ManifestDocBetter` и атомарная запись кэша (`os.CreateTemp` под `manifestPersistMu`), обновлены иконка приложения и встроенный манифест `embedded_nodes_v3.enc` (`v179606017` с `NL`/`AT` в `v5_transports`).
- **Горячее обновление манифеста (v4.2.3):** фоновый `watchManifestLoop` проверяет локальный кэш каждые `15 с` и удалённый подписанный манифест каждые `5 мин`. Новые серверы и регионы (`GB`, `CH`, `PL`) появляются без перезапуска и без обрыва соединения, а выведенные узлы корректно сбрасываются обратно на `auto`.
- **Чистый Go + Win32 GDI (v4.2.0):** нативный интерфейс заменил Wails v2 и React 19 — размер бинарника снизился с 16.3 МБ до ~12 МБ, исчезла зависимость от WebView2 и Node.js при сборке.
- **Чёткая типографика и трей Windows 11:** рендеринг переведён на ClearType + `Segoe UI Semibold`, убран конфликтующий `NIF_GUID` трея, добавлен перехват `TaskbarCreated` и авто-закрепление значка.
- **Умная диагностика и стабильность `Hydra-16` (v4.2.1–v4.2.2):** 2-probe Ping + `lastRx` watchdog, матрица X-Ray (`CF_ONLY_16KB` vs `FOREIGN_ASN_16KB`), 4-шаговое самовосстановление драйвера Wintun и кнопка «Починить автоматически».

[Полная история версий (v2.1.3 — v4.2.10)](CHANGELOG.md)

## Частые вопросы

### Бесплатные серверы без ключей

PixelTunnel полностью бесплатен и работает из коробки без ключей, подписок и регистрации. Обновления и новости сообщества публикуются в [Telegram · PixelTunnel](https://t.me/+DLRXwh4-IphlOTFi) и на [pixelstore.space](https://pixelstore.space/).

### Конфликтует ли с Zapret или GoodbyeDPI

В режиме Smart PAC домены YouTube и Discord прописаны в исключениях и идут в обход туннеля (`DIRECT`). Кроме того, при старте клиент проверяет наличие `winws.exe` или активного драйвера WinDivert и автоматически отключает собственную TLS-фрагментацию (`No-Split`), чтобы пакеты не ломались дважды.

### Как пустить через туннель Claude Code, Gemini CLI или WSL2

Запустите PixelTunnel, чтобы локальный прокси слушал `:17900` (HTTP/PAC) и `:17898` (SOCKS5), и задайте переменные окружения:

```powershell
# PowerShell
$env:HTTP_PROXY="http://127.0.0.1:17900"
$env:HTTPS_PROXY="http://127.0.0.1:17900"
$env:ALL_PROXY="socks5h://127.0.0.1:17898"
```

На macOS и Linux для этого достаточно выполнить `eval "$(pixeltunnel env)"`. Для WSL2 мост автоматически привязывается к подсети виртуального адаптера `vEthernet (WSL)` (`172.16.0.0/12`), не открывая порты наружу на `0.0.0.0`.

### Почему Windows Defender может предупреждать при запуске

Бинарник не подписан коммерческим EV-сертификатом, поэтому SmartScreen и Defender иногда показывают стандартное предупреждение для неизвестного `.exe`. Проверить файл перед запуском можно двумя способами:

- Сверить контрольную сумму файла с `SHA256SUMS.txt` из [GitHub Releases](https://github.com/keenfolk1-lgtm/antigravity-unlocker/releases/latest) командой `Get-FileHash .\PixelTunnel_v4.exe -Algorithm SHA256`.
- Собрать исполняемый файл локально из исходников в папке `src/`.

## Сборка из исходников

Для сборки на Windows достаточно **Go 1.26+** (`CGO_ENABLED=0`), компилятор C и Node.js больше не нужны:

```powershell
powershell -ExecutionPolicy Bypass -File .\build.ps1
```

Скрипт прогонит `go vet ./...`, офлайн-тесты, соберёт `dist\PixelTunnel_v4.exe`, запишет хэш в `dist\SHA256SUMS.txt` и проверит запуск с флагом `--selftest`.

Отдельный прогон юнит-тестов без сборки бинарника:

```sh
cd src
PIXEL_TEST_LOCAL_SANDBOX=1 go test -v ./...
```

## Исходный код и проверка целостности

- Весь код открыт и находится в `src/` (`main.go`, `app.go`, `internal/core/`, `internal/engine/`, `internal/diag/`, `internal/pac/`, `internal/config/`, `internal/ui/`).
- Подписанный манифест узлов (`manifest/nodes_v3.enc` и встроенный `src/internal/core/embedded_nodes_v3.enc`) проверяется по подписи ECDSA P-256 и хэшу SHA-256 с защитой от отката версии.
- Скрипт [build.ps1](build.ps1) и рабочий процесс [GitHub Actions](.github/workflows/build.yml) запускают `go vet ./...`, офлайн-тесты Go, собирают бинарник, генерируют `SHA256SUMS.txt` и прогоняют `--selftest`.

## Поддержать проект

Серверы обхода и обновления бесплатны. Если проект экономит вам время, можно поддержать оплату VPS:

- **Telegram Tribute:** [t.me/tribute/app?startapp=dU4B](https://t.me/tribute/app?startapp=dU4B)
- **Карта (МИР):** `2200 1537 7651 3229`
