# PixelTunnel v4.4.1
- Скачать: https://github.com/keenfolk1-lgtm/antigravity-unlocker/releases/latest
- Open-source split-tunneling прокси (Go): AI/IDE/TG/свои домены->туннель; .ru/.рф/.su/.by/банки/LAN->DIRECT.
- Без ключа (открытый бесплатный режим, PRO-ключи не нужны). Поддержка проекта (кнопка "Донат" в футере): Telegram Tribute https://t.me/tribute/app?startapp=dU4B или карта МИР 2200 1537 7651 3229.

## Windows (PixelTunnel_v4.exe)
- 1 EXE (~13МБ, Go Win32 GDI, без .NET/WebView2); SmartScreen: SHA256SUMS.txt.
- Шапка: v4.4.1, "Диагностика", "Настройки", тема, × (трей; выход: "Выйти из PixelTunnel"/трей->"Выход").
- Главный: "Запустить туннель"/"Остановить туннель"; плашка "Доступна версия" ("Обновить"/"×"); футер: Telegram-канал + "Донат ->" (экран "Поддержать проект": Tribute и копирование карты).
- Режимы: "Точечный (PAC)" (дефолт, :17890/proxy.pac, "Свои домены") | "Точечный (TUN)" (TUN-дефолт: AI/Codex/Claude/IDE, UAC) + "Весь ПК (VPN): Выкл/Вкл"->"Весь ПК (TUN)" (IPv4 кроме РФ/LAN, сброс DNS).
- "Страна выхода": до 8 чипов (AUTO, FI Финляндия, SE Швеция, NL Нидерланды, US США и др., обн. 5м).
- Multi-Exit по AI-провайдерам: при 403/гео-блоке одного провайдера (Gemini/Claude/OpenAI) клиент сам открывает доп. выход на чистом узле для него; в окне "Чистый вход (OAuth)" сворачивает всё на 1 IP; при Fail-closed границы страны не нарушаются.
- Быстрые действия: "Telegram · SOCKS5" (:17891, "Настроить в TG"); "Рестарт IDE" (Antigravity 2.0, --proxy-server, --disable-quic, AG_LS_PROXY, без http.proxyStrictSSL=false); "Рестарт Codex" (Codex Desktop через PAC, Standalone + MSIX).
- "Домены и трафик": "Добавить", умная "Проверить сайт" (DNS-подмена vs DoH, блок ТСПУ DIRECT_BLOCKED, 403 гео-блок GEO_403_NODE->"Сменить узел", связанные CDN/Auth->"+ В обход") и авто-блок "Заблокированы (RouteRadar)" с добавлением в 1 клик.
- "Диагностика" (3.0): 5 узлов, 4 сервиса (Antigravity/Gemini/Claude/TG), параллельные пробы, WFP/IPv6Sinkhole-защита от утечек DNS/IPv6, пассивные советы и безопасный de-elevated перезапуск Cursor/Windsurf, "Проверить заново", "Починить автоматически" (AutoFix), "Для бота" (компактная карточка в буфер без PII), "Отчёт .txt" (без секретов).
- "Настройки": 4 тумблера (сис.прокси, Fail-closed, автозапуск, трей), тема; "Профиль обхода DPI": "Авто" (Phantom-TLS Multi-SNI), "Анти-16КБ" (Hydra-16/stealth, быстрый 1.2с детектор 16КБ), "Резерв CF" (ip-bypass).
- Zapret/GoodbyeDPI: PAC->YouTube/Discord DIRECT + авто No-Split (winws.exe/WinDivert); с TUN конфликт->PAC.
- CLI на Windows: "Точечный (TUN)", "Рестарт Codex" (для Codex Desktop), или HTTP_PROXY/HTTPS_PROXY=http://127.0.0.1:17890, ALL_PROXY=socks5h://127.0.0.1:17891.

## macOS и Linux (только CLI)
- Установка: `curl -fsSL https://raw.githubusercontent.com/keenfolk1-lgtm/antigravity-unlocker/main/install.sh | sh` (~/.local/bin/pixeltunnel, SHA256SUMS.txt).
- НЕТ GUI-окна и локальной веб-панели - только CLI! Нет Win-фич: Wintun TUN UI, "Рестарт IDE" (вручную), GUI "Отчёт .txt" (`pixeltunnel doctor`).
- macOS ~/Applications/PixelTunnel.app: белая иконка - НЕ GUI, wrapper pixeltunnel://, тихо запускает `pixeltunnel start` в фоне без окна ("ничего не открылось").
- Порты: 127.0.0.1:17890 (HTTP/PAC)/17891 (SOCKS5); резерв 17900/17898 = уже запущен другой pixeltunnel (часто от PixelTunnel.app).
- Фикс: 1) `pkill -f pixeltunnel`; 2) `echo 'export PATH="$HOME/.local/bin:$PATH"' >> ~/.zshrc && source ~/.zshrc` (bash: ~/.bashrc); 3) `pixeltunnel start` (держать Терминал открытым; --region/--profile/--no-system-proxy/--headless; ставит PAC); 4) 2-я вкладка: `pixeltunnel status`, `pixeltunnel doctor` (--json/--symptom/--host), стоп `pixeltunnel stop`; 5) CLI: `eval "$(pixeltunnel env)"`.

## PixelSmartDNS (iOS/Android)
- Smart DNS без VPN (ChatGPT/Claude/Gemini): `/sdns` в ЛС бота (участникам группы).

## Коды диагностики
- CAUSE_CAPTIVE_PORTAL: Wi-Fi (http://neverssl.com); CAUSE_NO_INTERNET: сеть/файрвол/.ru; CAUSE_FOREIGN_TUN: чужой VPN->закрыть/PAC; CAUSE_CLOCK_SKEW: часы >90с->синхр.
- CAUSE_MANUAL_PROXY_CONFLICT (ручн.), CAUSE_PAC_UNREACHABLE/CAUSE_PAC_MISMATCH, CAUSE_ANTIGRAVITY_BLOCKED (cloudcode-pa): AutoFix.
- CAUSE_TUN_ZAPRET_CONFLICT: PAC; CAUSE_TUN_ADMIN_REQUIRED: UAC/PAC; CAUSE_TUN_INACTIVE/CAUSE_TUN_ADAPTER_DOWN: AutoFix/wintun.dll в искл. АВ/PAC; CAUSE_TUN_IPV6_LEAK: PAC/откл. IPv6 (WFP/IPv6Sinkhole закрывает утечку DNS/IPv6 в TUN); CAUSE_TUN_GEO_UNVERIFIED: проверить выход в TUN/повторить.
- CAUSE_FAIL_CLOSED_REGION: выбранный регион недоступен при Fail-closed -> сменить "Страну выхода"/AUTO/AutoFix.
- CAUSE_CERT_PIN_MISMATCH (CertPinMismatch): несовпадение TLS/SPKI-пина узла -> проверить сеть/АВ/обновить клиент; SNI_ONLY_BLOCK/HYDRA_STALL -> сменить профиль DPI ("Анти-16КБ"/"Резерв CF"/"Авто").
- CAUSE_WAF_CHALLENGE/429: временная проверка Cloudflare или перегрузка API -> подождать/сменить узел; OK_HEALTHY: всё исправно.
- CAUSE_AV_SSL_MITM (SSL АВ): PixelTunnel_v4.exe в искл.; CAUSE_HOSTS_OVERRIDE (etc\hosts): убрать AI.
- CAUSE_AG_ENV_MISSING (AG_LS_PROXY), CAUSE_IDE_LAUNCHED_BEFORE_TUNNEL: "Рестарт IDE" (Win)/рестарт IDE + `eval "$(pixeltunnel env)"` (Unix).
- CAUSE_CLI_NEEDS_TUN (codex/claude/gemini/cursor/windsurf): "Точечный (TUN)" или "Рестарт Codex" (Win)/`eval "$(pixeltunnel env)"` (Unix).
- CAUSE_GOOGLE_TERMS_DIRECT_BYPASS (google.com в custom_direct): убрать в "Домены".
- CAUSE_AI_GEOBLOCK_403 (403/Google Terms): сменить "Страну выхода"/AutoFix.
- CAUSE_SITE_BLOCKED (DIRECT/нет CDN): "Домены"->"Проверить сайт"->"+ В обход" (или RouteRadar).
- CAUSE_TSPU_16KB: "Анти-16КБ"/"Резерв CF"; залип Hydra-16 (HEALTHY/CF_ONLY_16KB)->"Авто".
- CAUSE_INELIGIBLE_TIERS: "Рестарт IDE"+"Чистый вход" (--disable-quic).
- CAUSE_TELEGRAM_SOCKS: туннель вкл? "Настроить в TG" (порт). CAUSE_IDLE: "Запустить туннель"/`pixeltunnel start`.
