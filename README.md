<p align="center">
  <img src="docs/avatar.png" alt="PixelTunnel" width="68" />
</p>

# PixelTunnel v4.2: open-source unlocker for Antigravity IDE, Cursor, Claude Code, and AI Studio

[![Release](https://img.shields.io/github/v/release/keenfolk1-lgtm/antigravity-unlocker?label=release&color=2ea44f)](https://github.com/keenfolk1-lgtm/antigravity-unlocker/releases/latest)
[![CI](https://github.com/keenfolk1-lgtm/antigravity-unlocker/actions/workflows/build.yml/badge.svg)](https://github.com/keenfolk1-lgtm/antigravity-unlocker/actions/workflows/build.yml)
[![Platforms](https://img.shields.io/badge/platform-Windows%20%7C%20macOS%20%7C%20Linux-blue)](https://github.com/keenfolk1-lgtm/antigravity-unlocker/releases/latest)
[![Go](https://img.shields.io/badge/Go-1.26+-00ADD8)](src/go.mod)
[![Website](https://img.shields.io/badge/site-pixelstore.space-111827)](https://pixelstore.space/)
[![Telegram Channel](https://img.shields.io/badge/Telegram-@pixel__antigravity__fix-26A5E4)](https://t.me/pixel_antigravity_fix)

[English version (README_EN.md)](README_EN.md)

PixelTunnel отправляет через прокси только запросы к AI-инструментам, IDE и выбранным сайтам, оставляя российские сервисы и локальную сеть в прямом подключении. На Windows это один файл `PixelTunnel_v4.exe` (~12 МБ) на чистом Go с нативным интерфейсом Win32: без .NET, без Node.js и без WebView2. На macOS и Linux клиент работает как CLI-сервис с локальной веб-панелью.

An open-source split-tunneling proxy and region unlocker for Windows, macOS, and Linux. It fixes `Your current account is not eligible`, `User location is not supported for the API use`, `HTTP 403`, and OAuth2 login failures in Google Antigravity IDE, Google AI Studio, Gemini CLI, Cursor, Claude Code, Codex CLI, Windsurf, ChatGPT, and Claude using a Go Chrome uTLS engine, adaptive PWP-5/Hydra-16 transport for 16KB DPI throttling, Zero-DNS Smart PAC, and an optional Wintun TUN mode.

- Скачать готовый билд: [GitHub Releases (v4.2.3)](https://github.com/keenfolk1-lgtm/antigravity-unlocker/releases/latest)
- Telegram-канал с обновлениями и помощью: [t.me/pixel_antigravity_fix](https://t.me/pixel_antigravity_fix)
- Статус проекта: [pixelstore.space](https://pixelstore.space/)
- Поддержать бесплатные серверы: [ai.pixelstore.space/donate](https://ai.pixelstore.space/donate)

<p align="center">
  <img src="docs/ui.png" alt="PixelTunnel v4.2 в тёмной теме" width="760" />
  <br />
  <sub>Главное окно PixelTunnel v4.2 на Windows (нативный Win32 GDI + ClearType)</sub>
</p>

<table>
  <tr>
    <td align="center" width="50%"><img src="docs/ui-light.png" alt="PixelTunnel v4.2 в светлой теме" /><br /><sub>Светлая тема</sub></td>
    <td align="center" width="50%"><img src="docs/ui-diag.png" alt="Диагностика PixelTunnel v4.2" /><br /><sub>Вкладка диагностики с проверкой сервисов</sub></td>
  </tr>
</table>

## Быстрая установка

### Windows (x64)

1. Скачайте `PixelTunnel_v4.exe` на странице [GitHub Releases](https://github.com/keenfolk1-lgtm/antigravity-unlocker/releases/latest).
2. Запустите файл и нажмите "Запустить туннель". Все основные AI-сервисы и IDE работают бесплатно без ключа.
3. Если вы ранее активировали ключ в v3.1.0, программа подхватит его из старого профиля автоматически.

### macOS (Apple Silicon / Intel) и Linux (x64 / ARM64)

Скрипт определяет архитектуру, скачивает бинарник, сверяет `SHA256SUMS.txt` и регистрирует обработчик `pixeltunnel://`:

```sh
curl -fsSL https://raw.githubusercontent.com/keenfolk1-lgtm/antigravity-unlocker/main/install.sh | sh
```

Основные команды:

```sh
pixeltunnel start            # запускает туннель и печатает адрес панели http://127.0.0.1:17890/ui?t=...
pixeltunnel status           # показывает активный узел, транспорт и задержку
pixeltunnel doctor           # запускает проверку сети, ТСПУ и доступности AI API
eval "$(pixeltunnel env)"    # задаёт HTTP_PROXY/HTTPS_PROXY/ALL_PROXY и AG_LS_PROXY в текущей оболочке
pixeltunnel activate <ключ>  # активирует старый PRO-ключ, если он у вас есть
```

## Какие ошибки и задачи решает

- Ошибки региона в Google Antigravity 2.0 / IDE, Google AI Studio и Gemini CLI (`Your current account is not eligible`, `User location is not supported for the API use`, `HTTP 403`, зависания OAuth2-входа и сбои MCP-серверов).
- Доступ к Cursor, Claude Code, Codex CLI, Windsurf, ChatGPT, Claude, Copilot, Perplexity, Midjourney, Suno и ElevenLabs без перевода всего системного трафика через зарубежный IP.
- Работа Telegram Desktop через встроенный локальный SOCKS5-прокси `127.0.0.1:17891` с кнопкой быстрой настройки, а также доступ к Spotify, X, Instagram, LinkedIn и Canva.
- Зависания Cloudflare на провайдерах с 16 КБ блокировкой ТСПУ: движок PWP-5 сам переключается между `Phantom-TLS` и `Hydra-16` с разбивкой запросов на мелкие кадры.
- Совместимость с `Zapret` (`winws.exe`) и `GoodbyeDPI`: домены YouTube и Discord идут напрямую (`DIRECT`), а при обнаружении WinDivert клиент отключает повторное дробление TLS.

## Режимы работы

![Схема маршрутизации PixelTunnel](docs/architecture.png)

По умолчанию включён точечный режим (Smart PAC): система получает локальный PAC-скрипт с `http://127.0.0.1:17890/proxy.pac` без локальных DNS-запросов (`dnsResolve`). Через туннель идут только AI-сервисы, IDE, Telegram и добавленные вами домены, а банки, госсайты, домены `.ru`/`.рф`/`.su`/`.by` и адреса `192.168.0.0/16` открываются напрямую. Дополнительно при старте на Windows синхронизируется переменная `AG_LS_PROXY` для `language_server` в Antigravity IDE, чтобы запущенную IDE не приходилось перезапускать.

Если нужно проксировать весь компьютер или программы, которые игнорируют системный PAC (игры, консольные утилиты, дочерние процессы), можно переключиться на режим "Весь ПК (TUN)" на базе встроенного драйвера Wintun (IPv4 TCP и DNS, с сохранением прямых маршрутов для локальных подсетей).

## Что изменилось в v4.2

- Нативный интерфейс Windows на чистом Go и Win32 GDI заменил Wails v2 и React 19: размер бинарника снизился с 16.3 МБ до ~12 МБ, исчезла зависимость от WebView2 и Node.js при сборке.
- Исправлен шрифт заголовков и подписей на Windows (ClearType + `Segoe UI Semibold`), убраны лишние фильтры в диагностике и ручные переключатели DPI с главного экрана.
- Добавлено автоматическое самовосстановление драйвера Wintun на Windows 10 и Windows 11 (удаление зависшего адаптера, сброс состояния сервиса и пересоздание интерфейса при ошибке инициализации).
- Исправлена видимость иконки в системном трее Windows 11: убран конфликтующий `NIF_GUID`, добавлен обработчик перезапуска `explorer.exe` (`TaskbarCreated`) и автоматическое закрепление значка при первом запуске.
- Почищена кросс-платформенная сборка ядра Go (`os_linux.go`, `os_darwin.go`) и убраны устаревшие проверки Node.js из `build.ps1` и [GitHub Actions](.github/workflows/build.yml).

[Полная история версий (v2.1.3 - v4.2.3)](CHANGELOG.md)

## Частые вопросы

### Бесплатные серверы и старые PRO-ключи

Выдача новых платных ключей закрыта, а бесплатные серверы работают без ограничений по времени для всех пользователей из коробки. Если у вас остался действующий PRO-ключ от прошлых версий, его можно ввести в настройках или передать в `pixeltunnel activate <ключ>`. Поддержать аренду серверов можно на [ai.pixelstore.space/donate](https://ai.pixelstore.space/donate).

### Конфликтует ли с Zapret или GoodbyeDPI

В режиме Smart PAC домены YouTube и Discord прописаны в исключениях и идут в обход туннеля (`DIRECT`). Кроме того, при старте клиент проверяет наличие `winws.exe` или активного драйвера WinDivert и автоматически отключает собственную TLS-фрагментацию (`No-Split`), чтобы пакеты не ломались дважды.

### Как пустить через туннель Claude Code, Gemini CLI или WSL2

Запустите PixelTunnel, чтобы локальный прокси слушал `:17890` (HTTP) и `:17891` (SOCKS5), и задайте переменные окружения:

```powershell
# PowerShell
$env:HTTP_PROXY="http://127.0.0.1:17890"
$env:HTTPS_PROXY="http://127.0.0.1:17890"
$env:ALL_PROXY="socks5h://127.0.0.1:17891"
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
- Подписанный манифест узлов (`manifest/nodes_v3.enc` и встроенный `src/internal/core/embedded_nodes_v3.enc`) проверяется по подписи ECDSA P-256 и хэшу SHA-256 с защитой от отката версии (`manifest/nodes_v3.enc` сохранён без изменений для совместимости с v3.1.0).
- Скрипт [build.ps1](build.ps1) и рабочий процесс [GitHub Actions](.github/workflows/build.yml) запускают `go vet ./...`, офлайн-тесты Go, собирают бинарник, генерируют `SHA256SUMS.txt` и прогоняют `--selftest`.
