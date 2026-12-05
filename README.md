<p align="center">
  <img src="docs/avatar.png" alt="PixelTunnel" width="68" />
</p>

# PixelTunnel v4.0 — Open-Source AI & IDE Unlocker (Antigravity, Cursor, Claude Code, Windsurf)

[![Release](https://img.shields.io/github/v/release/keenfolk1-lgtm/antigravity-unlocker?label=release&color=2ea44f)](https://github.com/keenfolk1-lgtm/antigravity-unlocker/releases/latest)
[![Platforms](https://img.shields.io/badge/platform-Windows%20%7C%20macOS%20%7C%20Linux-blue)](https://github.com/keenfolk1-lgtm/antigravity-unlocker/releases/latest)
[![Microsoft WDSI](https://img.shields.io/badge/Microsoft%20Defender-WDSI%20Verified%20Clean%20(v2.1.3)-2ea44f)](https://github.com/keenfolk1-lgtm/antigravity-unlocker/releases/tag/v2.1.3)
[![Website](https://img.shields.io/badge/site-pixelstore.space-111827)](https://pixelstore.space/)
[![Telegram Channel](https://img.shields.io/badge/Channel-@pixel__antigravity__fix-26A5E4)](https://t.me/pixel_antigravity_fix)

**Open-source cross-platform split-tunneling proxy & region unlocker** for **Windows**, **macOS**, and **Linux**. Fixes `location is not supported`, OAuth2 login, MCP servers, and API timeouts in **Google Antigravity 2.0 / IDE**, **Google AI Studio**, **Cursor**, **Claude Code**, **Gemini CLI**, **Codex CLI**, **Windsurf**, **ChatGPT**, and **Claude** using a native **Chrome uTLS** Go engine, adaptive **PWP-4 AEAD** full-duplex WebSocket + automatic **PWP-5 / Hydra-16** anti-16KB TSPU fallback, and **Zero-DNS Smart PAC** — without breaking local Russian/CIS sites or conflicting with **Zapret (`winws`)** / **GoodbyeDPI**.

Лёгкий и полностью открытый клиент для **Windows**, **macOS** и **Linux** с точечной маршрутизацией трафика (Smart PAC / Split-Tunneling), нативным движком **Chrome uTLS** и адаптивным шифрованным транспортом **PWP-4 AEAD** с автоматическим переключением на **PWP-5 / Hydra-16** при 16 КБ ТСПУ-блокировке.

- 📢 **Telegram-канал по обходу (обновления, гайды и помощь)**: [t.me/pixel_antigravity_fix](https://t.me/pixel_antigravity_fix)
- 🌐 **Официальный сайт / Статус проекта**: [pixelstore.space](https://pixelstore.space/)
- 💖 **Поддержать бесплатные серверы (Донат)**: [ai.pixelstore.space/donate](https://ai.pixelstore.space/donate)
- 📦 **Скачать готовый билд**: [GitHub Releases (v4.0)](https://github.com/keenfolk1-lgtm/antigravity-unlocker/releases/latest)

<p align="center">
  <img src="docs/ui.png" alt="PixelTunnel v4.0 UI — Obsidian Precision + PRISM ASCII" width="760" />
  <br />
  <sub>Интерфейс PixelTunnel v4.0 (Wails v2 + React 19 + встроенное Go uTLS / PWP-5 ядро)</sub>
</p>

<table>
  <tr>
    <td align="center" width="50%"><img src="docs/ui-light.png" alt="Светлая тема" /><br /><sub>Адаптивная светлая тема</sub></td>
    <td align="center" width="50%"><img src="docs/ui-diag.png" alt="Умная диагностика — ASCII-сканер" /><br /><sub>Диагностика · 5-узловой ASCII-сканер</sub></td>
  </tr>
</table>

![Схема маршрутизации PixelTunnel](docs/architecture.png)

## Что нового в v4.0
- **Новая архитектура Wails v2 + React 19 + TypeScript (`src/frontend/`)**: единый компактный исполняемый файл `PixelTunnel_v4.exe` (`CGO_ENABLED=0` + системный WebView2) без зависимости от .NET Framework и без отдельного дочернего процесса ядра.
- **Встроенный движок Go uTLS + PWP-4 AEAD + PWP-5 / Hydra-16 + Phantom-TLS (`src/internal/`)**: единое адресное пространство, Zero-DNS Smart PAC (`src/internal/pac`), граф причинности самодиагностики (`src/internal/diag`), управление сервисами и пользовательскими доменами (`src/internal/config`) и живой менеджер соединений (`src/internal/engine`).
- **Тихая read-only миграция с v3.1.0**: автоматическое чтение пользовательских доменов и ранее активированного ключа из профиля v3.1.0 без изменения старых файлов.
- **Автономная проверка `--selftest` и `--probe-live`**: встроенный headless self-test для CI и изолированная проверка живого апстрима PWP-5 без изменения системного прокси Windows.
- **Бесшовный подхват уже открытой Antigravity IDE без перезапуска**: автоматическое занятие стандартных портов `:17890/:17891` при их освобождении и синхронизация пользовательской переменной окружения `AG_LS_PROXY`.
- **Расширенная Диагностика 3.0 и автопочинка**: проверка доступности конкретных сервисов (Antigravity, Gemini API, Claude, Telegram), системная сводка, честные причины сбоев и кнопка «Починить автоматически».
- **Оптимизация CPU/GPU и живая смена профиля PWP-5**: 0% CPU в простое за счёт ограничения FPS (24 FPS), кэширования спрайтов и паузы анимаций в неактивном/свёрнутом окне, а также автоматическое переподключение туннеля с новым `DPIProfile` при переключении профиля транспорта.

## Что нового в v3.1.0
- **Умная самовосстанавливающаяся диагностика 3.0**: граф причинности (`PixelDiagnostics3.cs`), 9-шаговый авторемонт (`--autodiag-fix`), интерактивный блок «Проверить сайт» (`/__pixelcore/v4/test-site`) с автопоиском CDN-зависимостей (`/__pixelcore/v4/discover-deps`) и добавлением в 1 клик, быстрый X-Ray (`?fast=1`) и неразрушающая проверка MCP/IDE.
- **Умный главный экран, трей и Watchdog (FREE + PRO)**: живой мини-график скорости (`Sparkline ↓ / ↑`), тихий Anti-Sabotage баннер и фоновый Watchdog конфликтов со сторонними VPN/DPI, динамическая иконка трея с пингом и скоростью, глобальная горячая клавиша `Ctrl+Alt+P`.
- **Радар заблокированных сайтов, Быстрые паки и `pxpack://`**: автоматическая пометка подозрительно заблокированных доменов в Live Radar с кнопкой `+ В туннель (+CDN)`, 4 готовых пака доменов и обмен правилами в компактном формате `pxpack://v1/...`.
- **Спидтест туннеля и Раздача по Wi-Fi (LAN QR)**: замер скорости строго через туннель (`/__pixelcore/v4/speedtest`) и встроенный QR-код (`/lan-setup`) для Smart TV / консоли / телефона с изоляцией только вашей домашней подсети и защитой от SSRF.
- **Исправления стабильности PWP-5, Smart PAC и PixelTUN**: устранены потенциальные дедлоки/потери окна в `PWP5Session`, исправлена ошибка ложного IPv6-совпадения доменов на `fc*`/`fd*`/`fe80*` в Smart PAC, добавлен route-aware детектор сторонних TUN-адаптеров (`GetIpForwardTable` включая split-0 маршруты) и компактная вёрстка строк «Умного обхода».

## Что нового в v3.0.6
- **Устранён шторм ложных ретрансмитов в `Hydra-16`**: клиентская FIFO-очередь `Hydra-16` сжата с `32` до `6 КБ` (серверная до `12 КБ`), чтобы `PWP5PriorityScheduler` реально пропускал `SYN` / `ACK` / AI-кадры без очереди, минимальный RTO для HTTP-транспорта поднят до `1200 мс` (стартовый `1500 мс`, `fastRetrans` с `800 мс`), а лимит ретрансмитов применяется до обновления счётчиков.
- **Неблокирующая X-Ray матрица (`/__pixelcore/v4/diag-matrix`)**: закрытие проб вынесено из ожидания `wg.Wait()` и ограничено контекстом с возвратом частичных результатов.

## Что нового в v3.0.5
- **Новый чистый NL-сервер (`46.8.112.107`) и авто-маршрутизация `v5_transports`**: по умолчанию включены проверенные каналы `Phantom-TLS` (`www.svt.se`, `www.heise.de`) и обновлённая `Hydra-16 v2` без 16 КБ ТСПУ-фризов.
- **Anti-16KB `Hydra-16 v2` + `Phantom-TLS` с проверкой `36KB`-гейтом**: размер чанка снижен с `3584` до `2400 Б`, разделены сессии AI/Telegram и bulk-трафика, добавлен 12-секундный watchdog зависшего кадра (`firstSentAt` / `OutOfOrderGapAge`) и ротация Cloudflare Anycast `/16`.
- **X-Ray Диагностика 2.0**: кнопка диагностики и `GET /__pixelcore/v4/diag-matrix` автоматически строят матрицу проходимости провайдера (`Phantom-TLS`, `Hydra-16`, Direct) и формируют расширенный профиль ТСПУ в отчёте.

## Что нового в v3.0.4
- **Совместимость с серверным анти-16KB фиксом `Hydra-16` + QoS-приоритет для `AI Studio` и `Gemini`**: домены `aistudio.google.com`, `ai.studio`, `gemini.google.com`, `makersuite.google.com`, `accounts.google.com` и `cloudcode-pa.googleapis.com` переведены в приоритетную real-time AI-сессию (`3` параллельных воркера вместо `2`), что устраняет голодание OAuth2 / AI Studio на фоне загруженных потоков IDE.
- **Мгновенная параллельная диагностика**: проверка 5 каналов (`CloudCode`, `Gemini`, `AI Studio`, `OAuth2`, `РФ`) теперь выполняется параллельно с адаптивным таймаутом (`8 с` на `Hydra-16`) и без лишнего 45-секундного PWP-3 бенчмарка при активном `PWP-5/hydra-16`.

## Что нового в v3.0.3
- **Исправление зависаний `Hydra-16` на ТСПУ-провайдерах с лимитом 16 КБ**: общий кэш TLS 1.3 PSK-сессий по `SNI` (до 97% resumptions), уменьшенный стартовый бюджет холодных запросов (`5120 Б`), двустороннее ограничение размера тела (`C2S` до `4096 Б` + обратное сжатие `S2C`), детектор зависания тела за `2.2 с` с адаптивным понижением бюджета (`8192 -> 6144 -> 5120`) и 3 раунда автоматического восстановления PWP-5 (`30 с`) вместо мгновенного обрыва потоков.
- **Устранение замедления всего ПК (NAT flood) и утечки сокетов**: сериализованный `pre-dial` (до `2` тёплых сокетов вместо `8`, `0` при простое), ограничение глобальной частоты TLS-соединений, по-ролевой singleflight для WS, кэширование PID/сокетов Windows и системного `CertPool`, закрытие зависших half-closed TCP релеев и коалесцирование `AckOnly`/`WinUpdate`.
- **Изоляция AI и фонового трафика + честная диагностика**: AI, Gemini и Telegram остаются на отдельной сессии PWP-5, а сайты/YouTube изолированы в отдельном Bulk-канале без HOL-блокировки; диагностика больше не маскирует частичную деградацию (`000`) под полный `OK`.

## Что нового в v3.0.2
- **Ускорение PWP-5 / Hydra-16 при 16 КБ ТСПУ-блокировке**: добавлен пул прогретых TLS 1.3 соединений (`PreDialPool`, до 8 сокетов с прозрачным повтором при протухшем сокете), параллельная гонка RTT по Cloudflare Anycast IP (выбор самого быстрого IP), до 6 параллельных воркеров (`Hydra16DefaultWorkers=6`), адаптивное «тёплое» окно опроса (`35–65 мс` в первые 12 с после активности) и режим passthrough-шейпера без лишнего раздувания кадров внутри Hydra-16.
- **Быстрый и стабильный Telegram + TUN поверх Hydra-16**: выделенный приоритетный класс трафика и 0-RTT старт для Telegram DC (`443/80/5222`), мгновенный отказ UDP при активной Hydra-16 без таймаутов, динамическая привязка `IP_UNICAST_IF` со сбросом pre-dial пула при переключении TUN и автоматический bypass всех Cloudflare Anycast IP.

## Что нового в v3.0.1
- **Адаптивный выбор транспорта (полнодуплексный PWP-4/WS первым + мгновенный авто-фоллбэк на Hydra-16 при 16 КБ ТСПУ)**: на провайдерах без 16 КБ фриза Cloudflare используется быстрый полнодуплексный `PWP-4/WS` (низкий пинг, полная скорость YouTube/Telegram и пул `mediaPool`); при обнаружении 16 КБ ТСПУ-заморозки (`RunAntiFreezeProbe`) клиент автоматически переключается на `PWP-5 / Hydra-16`, кэширует профиль сети на 10 минут и сбрасывает кэш при смене сети (`Instant Wake`).
- **Исправлены зависания, скачки пинга и обрывы внутри Hydra-16**: включён SACK/RTO-ретрансмит для HTTP-транспорта (`IsReliableStream() == false`), добавлено самовосстановление пропущенных кадров через `PWP5FrameMigrate`, убрана 2-мегабайтная FIFO-очередь буферблоата (`24 КБ` жёсткий backpressure в приоритетный планировщик `PWP5PriorityScheduler`), отключён шторм 20-мс `AckOnly` HTTP-запросов, а параллельная выгрузка downlink увеличена до 4 активных воркеров (`9 КБ` на кадр) с быстрыми Cloudflare Anycast IP в первой волне и авто-даунгрейдом при сбое канареечного апгрейда.
- **Мгновенный замер пинга после подключения**: после установки сессии `PWP-4` выполняется немедленный асинхронный `Ping`, чтобы интерфейс сразу показывал реальный пинг без 15-секундного ожидания, а Diagnostics 4.0 тестирует именно активный транспорт (`PWP-4` или `Hydra-16`).

## Что нового в v3.0.0
- **Hydra-16 — обход жёсткой 16 КБ ТСПУ-заморозки на Cloudflare CDN**: каждый chunk-запрос (`≤ 8.2 КБ` / до `11.5 КБ` за кадр) отправляется по свежему TCP-соединению (`Connection: close` + TLS 1.3 PSK session resumption) с ротацией по пулу Anycast IP и failover рукопожатия до 5 адресов, исключая накопление счётчика ТСПУ на одном TCP-сокете.
- **Протокол PWP-5 (0-RTT + Session Resume + `Phantom-TLS`)**: 0-RTT открытие AI-потоков и бесшовная миграция сессии при обрыве несущего канала без `EOF` для активных запросов.
- **Обновлённый чистый интерфейс AI & IDE Unlocker**: из главного окна убраны рекламные VPN-кнопки и упоминания VPN-ботов; сохранён удобный доступ к бесплатным серверам, кнопка **«Поддержать проект» (Донат)** и компактная панель **«Ключ»** для владельцев ранее активированных PRO-ключей.
- **Диагностика 4.0 поверх PWP-5 + кроссплатформенный TUN (`macOS`/`Linux`) + Tray HUD + IDE MCP Healer**: сквозной тест `ECHO_META / 64KB DL / 32KB UL` работает поверх активного канала Hydra-16/PWP-5, добавлены системный трей с Edge App HUD, L3 TUN для macOS `utun` / Linux `/dev/net/tun` и исправление прокси в MCP-конфигах IDE.

## Что нового в v2.2.4
- **Удаление ECH (`0xfe0d`) и постквантовых shares (`X25519MLKEM768`) из Cloudflare uTLS ClientHello** + 36 КБ живая проверка канала при старте.
- **Приоритет полного манифеста и честная диагностика 16 КБ фриза**: при равной версии предпочтение всегда отдаётся полному JSON-манифесту edge/GitHub.

## Что нового в v2.2.3
- **Исправлена потеря рабочего Cloudflare-маршрута при переподключении и нажатии «Починить автоматически»**: разделены счётчик телеметрии Go-ядра (`ManifestVersion`) и реально применённая версия узлов в C# (`_csharpAppliedManifestVersion`), а `LoadCompatibleJsonString()` больше не сбрасывает загруженные узлы манифеста на старые fallback-IP.
- **Мгновенный выбор живого узла при старте Go-ядра (`runStartEngine`)**: если конфиг (`active_config.json`) содержит только кластерные адреса, Go-движок до старта `MuxManager` применяет локальный кэш или встроенный подписанный манифест `nodes_v3.enc`, не тратя таймауты на заблокированные IP.
- **Полный параллельный сбор манифеста и закреплённые пины Cloudflare CDN**: в список источников добавлен прямой опрос `ws.pixelstore.space/nodes_v3.enc`, в стартовый список SPKI-пинов включены промежуточные/корневые отпечатки Cloudflare Universal SSL (`WE1` и `GTS Root R4`), а в диагностике `[3/9]` включено принудительное обновление удалённого манифеста.

## Что нового в v2.2.2
- **Устранён ложный сброс UI «Туннель остановлен» (белая кнопка при живом Go-ядре)**: `MonitorLoop` больше не отключает системный прокси после единственного промаха 200-мс проверки локального порта — добавлен порог из 3 последовательных промахов по 600 мс в фоне, авто-восстановление и корректное завершение ядра без «зомби»-процесса.
- **Увеличен лимит памяти Go uTLS ядра (`GOMEMLIMIT=192MiB`)**: исключены частые GC-паузы под нагрузкой при большом количестве параллельных SSE/HTTP2-потоков IDE.
- **Устойчивый PWP-4 Ping и фильтрация виртуальных адаптеров в Instant Wake**: проверка канала в `standbyMaintenanceLoop` выполняет повторную попытку (`2×3 с`) и не разрывает сессию при недавнем активном RX-трафике (`<3 с`), а `Instant Wake` игнорирует виртуальные интерфейсы (`vEthernet (WSL)`, `Hyper-V`, `docker`, `tailscale` и т.д.) и временные IPv6-адреса.
- **Телеметрия `MuxTelemetry` в диагностическом отчёте**: в отчёт диагностики добавлен вывод счётчиков `Failovers`, `InstantWakes` и `LastWake`.

## Что нового в v2.2.1
- **Авто-патчер Antigravity `language_server` для Linux и macOS**: при запуске `pixeltunnel start` и через новую команду `pixeltunnel patch [--check] [--tiers-only] [--path <binary>]` движок автоматически патчит `language_server` (`ineligible_tiers` / `ineligibleTiers` → обход ограничения региона аккаунта + `HTTPS_PROXY` → `AG_LS_PROXY`), выполняет атомарную замену без `ETXTBSY`, применяет ad-hoc `codesign` на macOS Apple Silicon и мягко перезапускает затронутый `language_server`.
- **Проброс `AG_LS_PROXY` и проверка в Diagnostics 4.0**: `pixeltunnel env` теперь экспортирует `AG_LS_PROXY`, на Linux дополнительно обновляется `dbus-update-activation-environment --systemd AG_LS_PROXY`, а `pixeltunnel doctor` (`cardIDESockets`) проверяет наличие и состояние патча `language_server`.

## Что нового в v2.2.0
- **Новый интерфейс Obsidian Precision v2.2 + PRISM ASCII**: двухколоночное окно без пустых зазоров, живая переливающаяся ASCII-эмблема Google Antigravity, адаптивная светлая/тёмная тема (`#FAFBFD` / `#08090D`) и живой 5-узловой ASCII-сканер (`uTLS · PWP4 · PAC · IDE · AI`) в «Умной диагностике».
- **Улучшения Smart PAC и правил маршрутизации (Go-ядро)**: мгновенная санитизация и корректный откат при удалении пользовательских доменов, поддержка временных прокси-правил с авто-истечением по TTL без записи на диск и единый список системных прямых исключений.
- **Стабильность TUN/UDP, NAT и Instant Wake**: 2-секундная дедупликация пробуждения `Instant Wake`, неблокирующая очередь приёма UDP в TUN, строгая изоляция NAT по паре `(srcIP, srcPort)` и коалесинг UDP-событий в RouteRadar.

## Что нового в v2.1.4
- **Полная поддержка Google AI Studio и Gemini в браузере**: добавлены домены `ai.studio`, `usercontent.goog`, `cloud.google`, `run.app`, `web.app`, `firebaseapp.com`, `appspot.com`, `withgoogle.com`, `google.dev`, `alkalimakersuiteapplets.pa.clients6.google.com`, `webchannel-alkalimakersuite-pa.clients6.google.com`, а также все поддомены Google AI Studio / Build & Preview.
- **Google AI Studio в категории «ChatGPT, Claude, AI Studio и нейросети»**: теперь `aistudio.google.com`, `ai.studio` и `gemini.google.com` проксируются как при включённой галочке `Antigravity IDE`, так и при включённой категории нейросетей отдельно.
- **Исправлен резервный C# Smart PAC и добавлена проверка AI Studio**: из резервного генератора PAC удалены локальные DNS-вызовы `isInNet` и небезопасный fallback `; DIRECT`, а в сквозную диагностику добавлена проверка `aistudio.google.com`.

## Что нового в v2.1.3
- **Совместимость с `zapret` (`winws.exe`), `GoodbyeDPI` и `ByeDPI`**: автоматическое обнаружение активных WinDivert/DPI-утилит и переключение TLS-рукопожатия в режим `No-Split` без двойной фрагментации пакетов (шаг адаптации увеличен до `3500 мс`).
- **Корректная работа с PRO-ключами и защита от чужих VPN**: полная нормализация Reality-ключей `node.pixelstore.space`, мгновенный возврат понятных ошибок лицензии (`DEVICE_LIMIT`, `KEY_EXPIRED`, `INVALID_KEY`) и защита от чужих ключей (`vmess://`, `ss://`, сторонний `vless://`) с кнопкой «Сбросить на FREE».
- **Оптимизация ОЗУ и проверка Microsoft Defender**: жёсткий лимит памяти Go-ядра (`GOMEMLIMIT=96MiB`), увеличенный таймаут запуска под облачной проверкой Defender (`8 с`), устранена реентерабельность фонового цикла и случайное включение TUN без PRO-подписки. Заявка на сборку `v2.1.3` проверена Microsoft Security Intelligence (`Submission Completed — детект удалён`).
- **Встроенная диагностика без `curl.exe`**: HTTP-зонды работают напрямую через `HttpWebRequest`, подписанный офлайн-манифест `nodes_v3.enc` вшит в сборку, а в конце отчёта выводится готовый список **«Рекомендации (что сделать сейчас)»**.

## Ключевые возможности v2.0+
- **Транспорт PWP-4 AEAD (`ChaCha20-Poly1305` + `HKDF-SHA256`)**: аутентифицированное шифрование кадров, маскировка длины кадра с проверкой целостности (AD), padding и автоматический rekey сессии — с прозрачным fallback на **PWP-3** для обратной совместимости.
- **Chrome uTLS движок (`src/go-engine`, `CGO_ENABLED=0`)**: имитация TLS-отпечатка браузера Chrome (`HelloChrome_Auto`, fallback `HelloFirefox_Auto`), фрагментация `ClientHello` и строгий SPKI SHA-256 pinning (в Windows GUI встроен внутрь `PixelTunnel.exe` с безопасным fallback на C#-движок).
- **Smart PAC по умолчанию (`Zero-DNS`)**: чистый JS PAC на `http://127.0.0.1:17890/proxy.pac` без вызовов `dnsResolve()`, прямое прохождение локальных сетей и `.ru`/`.рф`/`.su`/`.by` доменов, плюс опция классического системного прокси (`ProxyEnable=1`) и аварийный `RunOnce` сброс.
- **Диагностика 4.0 «Сетевой Рентген»**: неразрушающие проверки по 6 карточкам (провайдер и Hosts, тест ТСПУ 64 КБ DL / 32 КБ MTU UL, Chrome uTLS и антивирусный SSL MITM, матрица узлов и горячий резерв, сокеты IDE по PID, живой «Пульс AI» для Gemini / Claude / OpenAI), «Живой радар» маршрутов с добавлением доменов в 1 клик и полностью локальный отчёт.
- **Instant Wake & Zero-Drop Hot-Failover**: отслеживание пробуждения после сна и смены сети, предварительно прогретая резервная сессия и мгновенное переключение при зависании канала.
- **Мост для WSL2 и CLI-агентов**: безопасная привязка только к подсети адаптера `vEthernet (WSL)` (`172.16.0.0/12`, без `0.0.0.0`) и готовый вывод переменных `HTTP_PROXY` / `HTTPS_PROXY` / `ALL_PROXY=socks5h://` для Claude Code, Codex CLI, Gemini CLI и терминалов IDE.
- **macOS, Linux и локальный Web-UI**: нативный CLI + тёмный локальный Web-UI (`/ui` с cookie + CSRF-защитой) и поддержка deep-link `pixeltunnel://activate?key=...`.

## Быстрая установка

### Windows (x64)
1. Скачайте **`PixelTunnel_v4.exe`** со страницы [GitHub Releases](https://github.com/keenfolk1-lgtm/antigravity-unlocker/releases/latest).
2. Запустите файл и нажмите **«Запустить»** (установка не требуется — все основные сервисы уже работают бесплатно).
3. Если у вас уже есть действующий PRO-ключ, он подхватится автоматически из профиля v3.1.0 или может быть введён в настройках.

### macOS (Apple Silicon M1–M4 / Intel) и Linux (x64 / ARM64)
Установка одной командой (определяет архитектуру, проверяет `SHA256SUMS.txt` и регистрирует `pixeltunnel://`):

```sh
curl -fsSL https://raw.githubusercontent.com/keenfolk1-lgtm/antigravity-unlocker/main/install.sh | sh
```

Запуск и управление:
```sh
pixeltunnel start            # запуск туннеля и вывод ссылки панели http://127.0.0.1:17890/ui?t=...
pixeltunnel activate <ключ>  # активация ранее выданного ключа (если есть)
pixeltunnel status           # статус подключения и узлов
pixeltunnel doctor           # консольная диагностика Network X-Ray 4.0
eval "$(pixeltunnel env)"    # экспорт прокси-переменных для CLI-агентов в текущей оболочке
```

## Что работает бесплатно и бессрочно
- **Antigravity 2.0, IDE и Терминал** — вход, плагины, MCP-серверы и AI-агенты
- **ChatGPT, Claude, Gemini, Cursor и нейросети** — Copilot, Midjourney, Suno, ElevenLabs, Perplexity
- **Telegram, Spotify и соцсети** — Telegram (включая настройку SOCKS5 в 1 клик), Spotify, Instagram, X, LinkedIn, Canva
- **Совместимость с Zapret / GoodbyeDPI** — в бесплатном режиме домены YouTube и Discord идут напрямую (`DIRECT`) и не конфликтуют со сторонними обходами

> **Примечание:** выдача новых VPN-ключей закрыта — все основные AI/IDE и социальные сервисы работают бесплатно без ключа. Действующие PRO-ключи, активированные ранее, продолжают поддерживаться через кнопку **«Ключ»** и `pixeltunnel activate <ключ>`. Поддержать работу бесплатных серверов можно на странице [ai.pixelstore.space/donate](https://ai.pixelstore.space/donate).

## Сборка из исходников

### Windows (Wails v2 + React 19 + Go uTLS движок)
Требуется **Go 1.26+** и **Node.js 20+**:

```powershell
# Сборка dist\PixelTunnel_v4.exe, генерация SHA256SUMS.txt и запуск --selftest:
powershell -ExecutionPolicy Bypass -File .\build.ps1
```

На выходе появится готовый `dist\PixelTunnel_v4.exe` и файл контрольных сумм `dist\SHA256SUMS.txt`.

### Только тесты Go (без UI)
```sh
cd src
PIXEL_TEST_LOCAL_SANDBOX=1 go test -v ./...
```

## Безопасность и проверка
- Весь исходный код открыт: backend и Wails-хост в `src/` (`main.go`, `app.go`, `internal/core/`, `internal/engine/`, `internal/diag/`, `internal/pac/`, `internal/config/`) и интерфейс в `src/frontend/`.
- Конфигурация узлов (`manifest/nodes_v3.enc` и встроенный `src/internal/core/embedded_nodes_v3.enc`) проверяются по цифровой подписи **ECDSA P-256** и хэшу **SHA-256** с персистентной защитой от отката версии (`manifest/nodes_v3.enc` сохранён без изменений для обратной совместимости с v3.1.0).
- Все бинарники, `go test ./...` и `--selftest` проверяются автоматически через [GitHub Actions](.github/workflows/build.yml).
