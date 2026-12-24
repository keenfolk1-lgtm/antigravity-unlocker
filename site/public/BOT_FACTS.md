# PixelTunnel v4.4.2
- Скачать: https://github.com/keenfolk1-lgtm/antigravity-unlocker/releases/latest
- Open-source split-tunneling прокси (Go): AI/IDE/TG/свои домены->туннель; .ru/.рф/.su/.by/банки/LAN->DIRECT.
- Без ключа (бесплатно, PRO-ключи не нужны). Поддержка ("Донат" в футере): Tribute https://t.me/tribute/app?startapp=dU4B или карта МИР 2200 1537 7651 3229.

## Windows (PixelTunnel_v4.exe)
- 1 EXE (~13МБ, Go Win32 GDI, без .NET/WebView2); SmartScreen: SHA256SUMS.txt.
- Шапка: v4.4.2, "Диагностика", "Настройки", тема, × (трей; выход: "Выйти из PixelTunnel"/трей->"Выход").
- Главный: "Запустить туннель"/"Остановить туннель"; плашка "Доступна версия" ("Обновить"/"×"); футер: TG-канал + "Донат ->" (Tribute и карта).
- Режимы: "Точечный (PAC)" (дефолт, :17890/proxy.pac, "Свои домены") | "Точечный (TUN)" (AI/Codex/Claude/IDE, UAC) + "Весь ПК (VPN)"->"Весь ПК (TUN)" (IPv4 кроме РФ/LAN, сброс DNS).
- "Страна выхода": до 8 чипов (AUTO, FI, SE, NL, US и др., обн. 5м).
- Multi-Exit (AI): при 403/гео-блоке Gemini/Claude/OpenAI доп. выход на чистом узле; в "Чистый вход (OAuth)" всё на 1 IP; Fail-closed соблюдается.
- Быстрые действия: "Telegram · SOCKS5" (:17891, "Настроить в TG"); "Рестарт IDE" (Antigravity 2.0, --proxy-server, --disable-quic, AG_LS_PROXY, без http.proxyStrictSSL=false); "Рестарт Codex" (Codex Desktop через PAC, Standalone + MSIX).
- "Домены и трафик": "Добавить", "Проверить сайт" (DNS vs DoH, DIRECT_BLOCKED, GEO_403_NODE->"Сменить узел", CDN/Auth->"+ В обход"), авто-блок "Заблокированы (RouteRadar)".
- "Диагностика" (3.0): 5 узлов, 4 сервиса (Antigravity/Gemini/Claude/TG), WFP/IPv6Sinkhole, de-elevated рестарт Cursor/Windsurf, "Проверить заново", "Починить автоматически" (AutoFix), "Для бота" (без PII), "Отчёт .txt" (без секретов).
- "Настройки": 4 тумблера (сис.прокси, Fail-closed, автозапуск, трей), тема; "Профиль обхода DPI": "Авто" (Phantom-TLS Multi-SNI), "Анти-16КБ" (Hydra-16/stealth, 1.2с детектор 16КБ), "Резерв CF" (ip-bypass).
- Zapret/GoodbyeDPI: PAC->YouTube/Discord DIRECT + авто No-Split (winws.exe/WinDivert); с TUN конфликт->PAC.
- CLI на Windows: "Точечный (TUN)", "Рестарт Codex" (Codex Desktop), или HTTP_PROXY/HTTPS_PROXY=http://127.0.0.1:17890, ALL_PROXY=socks5h://127.0.0.1:17891.

## macOS и Linux (только CLI)
- Установка: `curl -fsSL https://raw.githubusercontent.com/keenfolk1-lgtm/antigravity-unlocker/main/install.sh | sh` (~/.local/bin/pixeltunnel, SHA256SUMS.txt).
- НЕТ GUI-окна и локальной веб-панели - только CLI! Нет Win-фич: Wintun TUN UI, "Рестарт IDE", GUI "Отчёт .txt" (`pixeltunnel doctor`).
- macOS ~/Applications/PixelTunnel.app: белая иконка - НЕ GUI, wrapper pixeltunnel://, запускает `pixeltunnel start` в фоне без окна.
- Порты: 127.0.0.1:17890 (HTTP/PAC)/17891 (SOCKS5); 17900/17898 = уже запущен другой pixeltunnel (PixelTunnel.app).
- Фикс: 1) `pkill -f pixeltunnel`; 2) `echo 'export PATH="$HOME/.local/bin:$PATH"' >> ~/.zshrc && source ~/.zshrc` (bash: ~/.bashrc); 3) `pixeltunnel start` (держать Терминал открытым; --region/--profile/--no-system-proxy/--headless; ставит PAC); 4) 2-я вкладка: `pixeltunnel status`, `pixeltunnel doctor` (--json/--symptom/--host), стоп `pixeltunnel stop`; 5) CLI: `eval "$(pixeltunnel env)"`.

## PixelSmartDNS (iOS/Android)
- Smart DNS без VPN (ChatGPT/Claude/Gemini): `/sdns` в ЛС бота (участникам группы).

## Коды диагностики
- CAUSE_CAPTIVE_PORTAL: Wi-Fi (http://neverssl.com); CAUSE_NO_INTERNET: сеть/файрвол/.ru; CAUSE_CLOCK_SKEW: часы >90с->синхр.
- CAUSE_FOREIGN_TUN: чужой VPN->закрыть/PAC; v4.4.2 Teredo/ISATAP = ложное срабатывание (интерфейс Win, не отключать, исправлено в новой версии).
- CAUSE_MANUAL_PROXY_CONFLICT (ручн.), CAUSE_PAC_UNREACHABLE/CAUSE_PAC_MISMATCH, CAUSE_ANTIGRAVITY_BLOCKED (cloudcode-pa): AutoFix.
- CAUSE_TUN_ZAPRET_CONFLICT: PAC; CAUSE_TUN_ADMIN_REQUIRED: UAC/PAC; CAUSE_TUN_INACTIVE/CAUSE_TUN_ADAPTER_DOWN: AutoFix/wintun.dll в искл. АВ/PAC; CAUSE_TUN_IPV6_LEAK: PAC/откл. IPv6 (WFP/IPv6Sinkhole); CAUSE_TUN_GEO_UNVERIFIED: проверить TUN.
- CAUSE_TUN_WFP_ERROR (wfp_smhnr=false/wfp_err=): сбой WFP/SMHNR; при стороннем Smart DNS (Gemini DNS)->DNS на Авто (DHCP) + `ipconfig /flushdns`, админ или PAC.
- CAUSE_ANTIGRAVITY_NO_PLANS (`AntigravityLog:`/`AntigravityPlans:`/`AG:`, plan=no_plans, listed=0, license_required/licenxe_required): приоритетнее IneligibleTiers; OAuth/туннель ОК, 0 планов (смена страны/AutoFix не помогут)->другой Google-аккаунт ("Чистый вход"); при скачанном обновлении закрыть IDE; licenxe_required->чистая переустановка Antigravity.
- GCP Pay-As-You-Go (`aiplatform.googleapis.com` / Agent Platform API / billing to be enabled / `gen-lang-client-`): 0 личных планов; 2 пути: 1) другой аккаунт с личным планом ("Чистый вход"); 2) зарубежная карта в Billing GCP + включить Agent Platform API.
- CAUSE_FAIL_CLOSED_REGION: регион недоступен при Fail-closed->сменить "Страну выхода"/AUTO/AutoFix.
- CAUSE_CERT_PIN_MISMATCH (CertPinMismatch): несовпадение TLS/SPKI-пина->сеть/АВ/обновить клиент; SNI_ONLY_BLOCK/HYDRA_STALL->сменить профиль DPI ("Анти-16КБ"/"Резерв CF"/"Авто").
- CAUSE_WAF_CHALLENGE/429: проверка CF/перегрузка->подождать/сменить узел; OK_HEALTHY: всё исправно.
- CAUSE_AV_SSL_MITM (SSL АВ): PixelTunnel_v4.exe в искл.; CAUSE_HOSTS_OVERRIDE (etc\hosts): убрать AI.
- CAUSE_AG_ENV_MISSING (AG_LS_PROXY), CAUSE_IDE_LAUNCHED_BEFORE_TUNNEL: "Рестарт IDE" (Win)/рестарт IDE + `eval "$(pixeltunnel env)"` (Unix).
- CAUSE_CLI_NEEDS_TUN (codex/claude/gemini/cursor/windsurf): "Точечный (TUN)" или "Рестарт Codex" (Win)/`eval "$(pixeltunnel env)"` (Unix).
- CAUSE_GOOGLE_TERMS_DIRECT_BYPASS (google.com в custom_direct): убрать в "Домены".
- CAUSE_AI_GEOBLOCK_403 (403/Google Terms): сменить "Страну выхода"/AutoFix.
- CAUSE_SITE_BLOCKED (DIRECT/нет CDN): "Домены"->"Проверить сайт"->"+ В обход" (или RouteRadar).
- CAUSE_TSPU_16KB: "Анти-16КБ"/"Резерв CF"; залип Hydra-16 (HEALTHY/CF_ONLY_16KB)->"Авто".
- CAUSE_INELIGIBLE_TIERS: "Рестарт IDE"+"Чистый вход" (--disable-quic).
- CAUSE_TELEGRAM_SOCKS: туннель вкл? "Настроить в TG" (порт). CAUSE_IDLE (UptimeSec: 0 / HTTP :0 / прокси остановлены): "Запустить туннель"/`pixeltunnel start` и снять "Отчёт .txt", не останавливая туннель.
