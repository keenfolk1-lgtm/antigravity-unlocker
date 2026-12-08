(() => {
  'use strict';

  const metaScheme = document.querySelector('meta[name="color-scheme"]');
  const darkMQ = window.matchMedia('(prefers-color-scheme: dark)');
  const reducedMotionMQ = window.matchMedia('(prefers-reduced-motion: reduce)');

  const I18N = {
    ru: {
      page_title: 'PixelTunnel v4.2 — Open-Source Unlocker для Antigravity IDE, Cursor и AI-сервисов',
      skip_link: 'Перейти к основному содержимому',
      nav_aria: 'Навигация по странице',
      nav_features: 'Возможности',
      nav_routing: 'Маршрутизация',
      nav_interface: 'Интерфейс',
      nav_install: 'Установка',
      nav_faq: 'Вопросы',
      theme_to_light: 'Переключить на светлую тему',
      theme_to_dark: 'Переключить на тёмную тему',
      hero_badge: 'GO 1.26 · WIN32 GDI · БЕЗ КЛЮЧА · OPEN SOURCE',
      hero_title: 'Точечный прокси для&nbsp;Antigravity&nbsp;IDE и&nbsp;AI&#8209;инструментов',
      hero_lead: 'Проксирует только запросы к&nbsp;AI&#8209;сервисам и&nbsp;IDE, оставляя банки и&nbsp;сайты&nbsp;РФ напрямую. Один&nbsp;EXE <span class="tabular">~12,5&nbsp;МБ</span> без&nbsp;Node.js и&nbsp;WebView2.',
      hero_cta_win: 'Скачать PixelTunnel_v4.exe',
      hero_cta_unix: 'macOS и Linux',
      link_sha: 'SHA256SUMS.txt',
      link_changelog: 'Changelog',
      link_donate: 'Поддержать серверы',
      prism_aside_aria: 'Оптический стенд ASCII-призмы PixelTunnel',
      prism_canvas_aria: 'ASCII-призма PixelTunnel v4.2',
      prism_states_aria: 'Режим шейдера призмы',
      prism_status_connected: 'Подключён',
      prism_status_connecting: 'Поиск узла',
      prism_status_idle: 'Остановлен',
      prism_pause: 'Пауза',
      prism_play: 'Запуск',
      prism_pause_aria: 'Поставить анимацию призмы на паузу',
      prism_play_aria: 'Возобновить анимацию призмы',
      state_connected: 'Подключён',
      state_connecting: 'Поиск узла',
      state_idle: 'Остановлен',
      ledger_aria: 'Ключевые характеристики',
      spec_bin_dt: 'Бинарник Win32 GDI',
      spec_bin_note: 'Чистый Go&nbsp;1.26 с&nbsp;<span class="tabular">0&nbsp;%</span> CPU в&nbsp;простое, без&nbsp;Node.js и&nbsp;WebView2',
      spec_pac_dt: 'Zero-DNS маршрутизация',
      spec_pac_note: 'Локальный Smart PAC и&nbsp;SOCKS5 без&nbsp;вызовов <code>dnsResolve()</code>',
      spec_trans_dt: 'Адаптивный транспорт',
      spec_trans_note: 'Chrome uTLS и&nbsp;обход 16&nbsp;КБ блокировок, режим <code>No&#8209;Split</code>',
      spec_ptm_dt: 'Манифест узлов PTM3',
      spec_ptm_note: 'Защита от&nbsp;отката версии и&nbsp;обновление раз в&nbsp;<span class="tabular">5&nbsp;минут</span>',
      feat_kicker: '01 · АРХИТЕКТУРА',
      features_title: 'Блокировки, транспорт PWP&#8209;5 и&nbsp;защита IDE',
      features_sub: 'Точечный шлюз для&nbsp;IDE, CLI&#8209;агентов и&nbsp;API за&nbsp;фильтрацией 16&nbsp;КБ.',
      feat_errors_title: 'Устраняемые ошибки и каталог доменов',
      feat_errors_desc: 'Снимает региональные отказы и&nbsp;обрывы OAuth2 при&nbsp;входе и&nbsp;работе в&nbsp;IDE, браузере и&nbsp;терминале:',
      feat_tools_label: 'Встроенная база маршрутизации:',
      feat_pwp_title: 'Адаптивный транспорт PWP-5 и Zapret No-Split',
      feat_pwp_desc: 'Канал <code>Phantom&#8209;TLS</code> имитирует Chrome uTLS. При&nbsp;зависании потока на&nbsp;<span class="tabular">16&nbsp;КБ</span> клиент переходит на&nbsp;<code>Hydra&#8209;16</code> с&nbsp;мелкой нарезкой кадров и&nbsp;возвращается после стабилизации маршрута.',
      feat_pwp_li1: '2&#8209;probe Ping и&nbsp;<code>lastRx</code> watchdog защищают от&nbsp;тихих зависаний',
      feat_pwp_li2: 'Автодетект <code>winws.exe</code> (Zapret) и&nbsp;WinDivert включает режим <code>No&#8209;Split</code>',
      feat_pwp_li3: 'Изоляция сессий AI и&nbsp;Telegram от&nbsp;фонового трафика',
      feat_ide_title: 'Подхват открытой IDE (AG_LS_PROXY) и мост WSL2',
      feat_ide_desc: 'На&nbsp;Windows синхронизирует <code>AG_LS_PROXY</code> для работающего процесса <code>language_server</code> в&nbsp;Antigravity&nbsp;IDE без&nbsp;перезапуска и&nbsp;восстанавливает системный WinINet при&nbsp;остановке.',
      feat_tg_desc: 'Локальный SOCKS5 на&nbsp;<code>127.0.0.1:17891</code> настраивает Telegram Desktop в&nbsp;один клик. Для&nbsp;WSL2 мост слушает только <code>vEthernet&nbsp;(WSL)</code> и&nbsp;не&nbsp;открывает порт на&nbsp;<code>0.0.0.0</code>.',
      feat_ptm_title: 'Подписанный манифест PTM3 и горячее обновление',
      feat_ptm_desc: 'Список узлов <code>nodes_v3.enc</code> проверяется по&nbsp;подписи ECDSA&nbsp;P&#8209;256 и&nbsp;защите от&nbsp;отката версии. Новые серверы подтягиваются каждые <span class="tabular">5&nbsp;минут</span> без&nbsp;разрыва сессии.',
      routing_kicker: '02 · МАРШРУТИЗАЦИЯ',
      routing_title: 'Инспектор Zero&#8209;DNS Smart&nbsp;PAC и&nbsp;режимы работы',
      routing_sub: 'Проверьте маршрут любого домена по&nbsp;точной логике <code>src/internal/pac/pac.go</code> и&nbsp;<code>domains.go</code>.',
      pac_input_label: 'Домен или локальный IP для трассировки',
      pac_check_btn: 'Проверить',
      pac_presets_aria: 'Примеры доменов',
      pac_trace_aria: 'Трассировка правил FindProxyForURL',
      trace_step1: 'Private / Plain',
      trace_step3: 'Custom / Temp OAuth',
      trace_step4: '.ru/.рф/.by + RUDirect',
      trace_step6: 'Default fallthrough',
      pac_note: 'В&nbsp;<code>FindProxyForURL</code> не&nbsp;используются вызовы <code>dnsResolve()</code>, поэтому браузер и&nbsp;система не&nbsp;зависают при&nbsp;проверке локальных адресов.',
      mode_pac_title: 'Точечный (Smart PAC)',
      mode_default_tag: 'По умолчанию',
      mode_pac_desc: 'Проксирует только AI&#8209;платформы, IDE, пакетные реестры (<code>npm</code>, <code>pypi</code>, <code>ghcr.io</code>) и&nbsp;добавленные вами домены. Банки, госсайты, <code>.ru</code>/<code>.рф</code>, YouTube и&nbsp;Discord идут напрямую, а&nbsp;Telegram работает через локальный SOCKS5.',
      mode_tun_title: 'Весь ПК (Wintun TUN)',
      mode_tun_desc: 'Виртуальный адаптер Wintun на&nbsp;Windows для&nbsp;CLI&#8209;утилит и&nbsp;дочерних процессов, игнорирующих системный PAC. Локальные подсети остаются в&nbsp;обходе, а&nbsp;при&nbsp;сбоях на&nbsp;Windows&nbsp;10/11 работает <span class="tabular">4&#8209;шаговое</span> самовосстановление драйвера.',
      ui_kicker: '03 · ИНТЕРФЕЙС',
      ui_title: 'Нативный Win32&#8209;интерфейс без&nbsp;Electron и&nbsp;WebView2',
      ui_sub: 'Переписан в&nbsp;v4.2 с&nbsp;Wails/React на&nbsp;чистый Go и&nbsp;Win32&nbsp;GDI с&nbsp;ClearType. Размер файла снизился с&nbsp;<span class="tabular">16,3&nbsp;МБ</span> до&nbsp;<span class="tabular">~12,5&nbsp;МБ</span>.',
      ui_tabs_aria: 'Скриншоты интерфейса PixelTunnel',
      tab_ui_dark: 'Тёмная тема · Carbon #0A0A0A',
      tab_ui_light: 'Светлая тема · Warm Paper #F7F7F5',
      tab_ui_diag: 'Диагностика 3.0 · X-Ray & AutoFix',
      cap_ui_dark: 'Главное окно PixelTunnel v4.2 в&nbsp;тёмной теме (Carbon #0A0A0A): ASCII&#8209;призма, выбор режима PAC/TUN, страна выхода и&nbsp;быстрая настройка Telegram SOCKS5.',
      cap_ui_light: 'Светлая тема Warm Paper (#F7F7F5): переключение профиля транспорта и&nbsp;настройка Telegram в&nbsp;один клик.',
      cap_ui_diag: 'Диагностика 3.0: проверка Antigravity, Gemini API, Claude и&nbsp;Telegram, матрица X&#8209;Ray и&nbsp;кнопка «Починить автоматически».',
      install_kicker: '04 · УСТАНОВКА И CLI',
      install_title: 'Установка, CLI и&nbsp;проверка подлинности',
      install_sub: 'Работает из&nbsp;коробки с&nbsp;бесплатными серверами. Прежние PRO&#8209;ключи и&nbsp;свои домены из&nbsp;v3.1.0 переносятся автоматически.',
      install_tabs_aria: 'Выбор операционной системы',
      tab_os_src: 'Сборка из исходников',
      win_step1: 'Скачайте <code>PixelTunnel_v4.exe</code> со&nbsp;страницы <a href="https://github.com/keenfolk1-lgtm/antigravity-unlocker/releases/latest" target="_blank" rel="noopener noreferrer">GitHub Releases</a>.',
      win_step2: 'Запустите файл и&nbsp;нажмите «Запустить туннель». Ключ не&nbsp;требуется.',
      win_step3: 'При&nbsp;желании сверьте контрольную сумму файла в&nbsp;PowerShell:',
      unix_desc: 'Скрипт определяет архитектуру (Apple Silicon / Intel / Linux x64 &amp; ARM64), скачивает бинарник, проверяет <code>SHA256SUMS.txt</code> и&nbsp;регистрирует <code>pixeltunnel://</code>:',
      wsl_desc: 'Задайте переменные окружения в&nbsp;PowerShell для&nbsp;Claude Code, Codex CLI или Gemini CLI, либо используйте <code>eval "$(pixeltunnel env)"</code> на&nbsp;Linux/macOS и&nbsp;WSL2:',
      wsl_note: 'В&nbsp;WSL2 локальный мост автоматически слушает подсеть виртуального адаптера <code>vEthernet&nbsp;(WSL)</code> (<code>172.16.0.0/12</code>) и&nbsp;никогда не&nbsp;публикует порты на&nbsp;<code>0.0.0.0</code>.',
      src_desc: 'Требуется только <strong>Go&nbsp;1.26+</strong> (<code>CGO_ENABLED=0</code>). Компилятор&nbsp;C и&nbsp;Node.js больше не&nbsp;нужны:',
      release_title: 'Что нового в&nbsp;релизе v4.2.6',
      rel_li1: 'Сетка стран выхода расширена под&nbsp;4+ регионов (<code>AUTO</code>, <code>NL</code>, <code>AT</code>, <code>SE</code>, <code>FI</code>); в&nbsp;PWP&#8209;5 устранены ложные 5&#8209;секундные обрывы на&nbsp;джиттере и&nbsp;закрытие последней живой сессии.',
      rel_li2: 'Добавлены <code>AckStallAge</code>&#8209;фильтр при загрузке, 36&nbsp;КБ&#8209;гейт MBB <code>PWP5&#8209;Mux</code>, скользящие <code>60/90&nbsp;с</code> таймауты plain&#8209;HTTP и&nbsp;живой подхват более быстрых новых серверов (<code>ReevaluateManifestUpdate</code>).',
      rel_li3: 'Обновлён встроенный манифест <code>embedded_nodes_v3.enc</code> до&nbsp;<code>v179606020</code> (<code>4.2.6</code>), а&nbsp;опубликованный <code>manifest/nodes_v3.enc</code> — до&nbsp;<code>v179606021</code> (<code>NL</code>, <code>AT</code>, <code>SE</code>, <code>FI</code>).',
      rel_cta: 'Открыть полный Changelog',
      faq_kicker: '05 · ВОПРОСЫ',
      faq_title: 'Частые вопросы',
      faq_sub: 'Ответы про&nbsp;ключи, Zapret, Windows SmartScreen и&nbsp;проверку сборок.',
      faq_q1: 'Нужен ли ключ или подписка для работы?',
      faq_a1: 'Нет. Выдача новых платных ключей закрыта, а&nbsp;бесплатные серверы работают без&nbsp;ограничений по&nbsp;времени из&nbsp;коробки. Действующие PRO&#8209;ключи от&nbsp;v3.1.0 подхватываются автоматически или через <code>pixeltunnel activate</code>.',
      faq_q2: 'Конфликтует ли PixelTunnel с Zapret или GoodbyeDPI?',
      faq_a2: 'Нет. В&nbsp;режиме Smart PAC домены YouTube и&nbsp;Discord идут напрямую (<code>DIRECT</code>). При&nbsp;старте клиент проверяет наличие <code>winws.exe</code> или драйвера WinDivert и&nbsp;автоматически отключает собственную TLS&#8209;фрагментацию (<code>No&#8209;Split</code>).',
      faq_q3: 'Почему Windows Defender или SmartScreen предупреждают при первом запуске?',
      faq_a3: 'Бинарник не&nbsp;подписан коммерческим EV&#8209;сертификатом, поэтому SmartScreen показывает стандартное предупреждение для&nbsp;неизвестного <code>.exe</code>. Сверьте хэш файла с&nbsp;<code>SHA256SUMS.txt</code> из&nbsp;релиза или соберите бинарник из&nbsp;<code>src/</code>.',
      faq_q4: 'Как проверяется целостность серверов и открытого кода?',
      faq_a4: 'Весь код клиента открыт в&nbsp;<code>src/</code>, а&nbsp;релизные бинарники собираются чистым Go без&nbsp;внешних скриптов. Манифест узлов (<code>nodes_v3.enc</code>) проверяется встроенным ключом по&nbsp;подписи ECDSA&nbsp;P&#8209;256 и&nbsp;защите от&nbsp;отката версии.',
      faq_q5: 'Как поддержать бесплатные серверы проекта?',
      faq_a5: 'Вы можете поставить звёздочку репозиторию на&nbsp;GitHub или помочь с&nbsp;арендой зарубежных узлов на&nbsp;странице проекта.',
      faq_donate_btn: 'Перейти к донату (ai.pixelstore.space/donate)',
      footer_releases: 'Релизы',
      footer_donate: 'Донат',
      copied: 'Скопировано',
      copy_failed: 'Ошибка',
      pac_verdict_proxy: 'PROXY · Туннель PWP-5',
      pac_verdict_direct: 'DIRECT · Напрямую',
      pac_err_empty: 'Введите доменное имя или локальный IP для проверки.',
      pac_reason_private: 'Шаг 1 (Private / Plain): локальный или частный адрес ({rule}) всегда идёт в обход прокси (DIRECT).',
      pac_reason_bypass: 'Шаг 2 (BuiltinSelfBypassDomains): системное исключение ({rule}) — никогда не зацикливается в локальный прокси.',
      pac_reason_tld: 'Шаг 4 (ccTLD): национальная доменная зона ({rule}) всегда открывается напрямую через провайдера.',
      pac_reason_ru_direct: 'Шаг 4 (RUDirectDomains): российский сервис ({rule}) — прямое подключение без прокси.',
      pac_reason_ai: 'Шаг 5 (AIAndIDEDomains): совпадение с правилом {rule} — трафик идёт через Chrome uTLS шлюз.',
      pac_reason_default: 'Шаг 6 (Default DIRECT): домен не входит в AIAndIDEDomains и остаётся DIRECT (при необходимости добавляется в «Свои домены»).',
      prism_hint: 'клик — импульс',
      pwp_viz_aria: 'Режим визуализации транспорта PWP-5',
      pwp_tab_phantom: 'Phantom-TLS · Chrome uTLS',
      pwp_tab_hydra: 'ТСПУ 16 КБ → Hydra-16',
      pwp_canvas_aria: 'Схема передачи кадров PWP-5 через границу 16 КБ',
      pwp_spec_phantom: 'uTLS · Chrome ClientHello',
      pwp_spec_hydra: 'Hydra-16 · нарезка 2400 B',
      pwp_boundary: '16 КБ ТСПУ',
      pwp_exit: 'УЗЕЛ PWP-5',
      plate_zoom_aria: 'Открыть скриншот в масштабе 1:1',
      dialog_close_aria: 'Закрыть окно',
      cmdk_trigger_aria: 'Открыть палитру команд и проверку PAC (Ctrl+K)',
      cmdk_btn: 'Поиск',
      cmdk_dialog_title: 'Палитра команд и проверка Smart PAC',
      cmdk_placeholder: 'Команда, раздел, ОС или домен для Smart PAC...',
      cmdk_results_aria: 'Результаты поиска',
      cmdk_foot_nav: '↑↓ выбор · ↵ выполнить · ESC закрыть',
      cmdk_foot_pac: 'Любой домен → Smart PAC',
      cmdk_group_pac: 'Живая проверка Smart PAC',
      cmdk_group_sections: 'Разделы страницы',
      cmdk_group_tabs: 'Вкладки интерфейса и ОС',
      cmdk_group_presets: 'Примеры доменов PAC',
      cmdk_group_actions: 'Действия и инструменты',
      cmdk_empty: 'Ничего не найдено. Введите домен (например, discord.com) для проверки Smart PAC.',
      cmdk_pac_sub: 'Проверить в инспекторе Smart PAC · Шаг {step}',
      cmdk_act_theme: 'Переключить тему (Carbon / Warm Paper)',
      cmdk_act_lang: 'Switch language to English (EN)',
      cmdk_act_dl: 'Скачать PixelTunnel_v4.exe для Windows',
      cmdk_act_gh: 'Открыть репозиторий на GitHub',
      cmdk_act_changelog: 'Открыть Changelog релизов',
      cmdk_act_prism: 'Пауза / запуск ASCII-призмы'
    },
    en: {
      page_title: 'PixelTunnel v4.2 — Open-Source Unlocker for Antigravity IDE, Cursor & AI Tools',
      skip_link: 'Skip to main content',
      nav_aria: 'Page navigation',
      nav_features: 'Features',
      nav_routing: 'Routing',
      nav_interface: 'Interface',
      nav_install: 'Install',
      nav_faq: 'FAQ',
      theme_to_light: 'Switch to light theme',
      theme_to_dark: 'Switch to dark theme',
      hero_badge: 'PURE GO 1.26 · WIN32 GDI · NO LICENSE KEY · OPEN SOURCE',
      hero_title: 'Split-tunnel proxy for&nbsp;Antigravity&nbsp;IDE and&nbsp;AI&nbsp;tools',
      hero_lead: 'Routes only AI&nbsp;platforms and&nbsp;IDEs through the tunnel while keeping domestic sites and&nbsp;LAN direct. Single <span class="tabular">~12.5&nbsp;MB</span> Win32 binary.',
      hero_cta_win: 'Download PixelTunnel_v4.exe',
      hero_cta_unix: 'macOS & Linux',
      link_sha: 'SHA256SUMS.txt',
      link_changelog: 'Changelog',
      link_donate: 'Support free servers',
      prism_aside_aria: 'Interactive PixelTunnel ASCII prism bench',
      prism_canvas_aria: 'PixelTunnel v4.2 ASCII prism',
      prism_states_aria: 'Prism shader state',
      prism_status_connected: 'Connected',
      prism_status_connecting: 'Probing',
      prism_status_idle: 'Idle',
      prism_pause: 'Pause',
      prism_play: 'Play',
      prism_pause_aria: 'Pause prism animation',
      prism_play_aria: 'Resume prism animation',
      state_connected: 'Connected',
      state_connecting: 'Probing',
      state_idle: 'Idle',
      ledger_aria: 'Key specifications',
      spec_bin_dt: 'Win32 GDI binary',
      spec_bin_note: 'Pure Go 1.26 with <span class="tabular">0%</span> idle CPU, zero Node.js or WebView2',
      spec_pac_dt: 'Zero-DNS routing',
      spec_pac_note: 'Local Smart PAC and SOCKS5 without <code>dnsResolve()</code> calls',
      spec_trans_dt: 'Adaptive transport',
      spec_trans_note: 'Chrome uTLS with 16 KB DPI failover and <code>No&#8209;Split</code> mode',
      spec_ptm_dt: 'PTM3 node manifest',
      spec_ptm_note: 'Anti-rollback signed list hot-reloaded every <span class="tabular">5 minutes</span>',
      feat_kicker: '01 · ARCHITECTURE',
      features_title: 'Blocks fixed, PWP-5 transport &amp; IDE hook',
      features_sub: 'Targeted proxy gateway for IDEs, CLI coding agents, and APIs behind 16 KB DPI throttling.',
      feat_errors_title: 'Errors resolved & built-in routing catalog',
      feat_errors_desc: 'Clears region locks and OAuth2 login timeouts across IDEs, web apps, and terminal agents:',
      feat_tools_label: 'Built-in routing catalog:',
      feat_pwp_title: 'Adaptive PWP-5 transport & Zapret No-Split',
      feat_pwp_desc: 'Primary <code>Phantom-TLS</code> emulates Chrome uTLS. When 16 KB throttling stalls a stream, the client switches to chunked <code>Hydra-16</code> framing and promotes back once stable.',
      feat_pwp_li1: '2-probe Ping + <code>lastRx</code> watchdog eliminates silent tunnel stalls',
      feat_pwp_li2: 'Auto-detects <code>winws.exe</code> (Zapret) and WinDivert to enable <code>No-Split</code>',
      feat_pwp_li3: 'Isolates interactive AI and Telegram streams from bulk traffic',
      feat_ide_title: 'Zero-restart IDE hook (AG_LS_PROXY) & WSL2 bridge',
      feat_ide_desc: 'Syncs <code>AG_LS_PROXY</code> for running Antigravity <code>language_server</code> processes on Windows without restarts and restores WinINet on stop.',
      feat_tg_desc: 'Built-in SOCKS5 on <code>127.0.0.1:17891</code> configures Telegram Desktop in one click. On WSL2, the bridge binds only to <code>vEthernet (WSL)</code> and never to <code>0.0.0.0</code>.',
      feat_ptm_title: 'Signed PTM3 manifest & 5-minute hot-reload',
      feat_ptm_desc: 'Node list <code>nodes_v3.enc</code> is verified by ECDSA P-256 signature and anti-rollback version checks. New exit nodes reload every <span class="tabular">5 minutes</span> without dropping connections.',
      routing_kicker: '02 · ROUTING',
      routing_title: 'Zero-DNS Smart PAC Inspector &amp; modes',
      routing_sub: 'Trace any domain using the exact precedence rules from <code>src/internal/pac/pac.go</code> and <code>domains.go</code>.',
      pac_input_label: 'Domain or local IP address to trace',
      pac_check_btn: 'Evaluate',
      pac_presets_aria: 'Sample domains',
      pac_trace_aria: 'FindProxyForURL rule precedence trace',
      trace_step1: 'Private / Plain',
      trace_step3: 'Custom / Temp OAuth',
      trace_step4: '.ru/.рф/.by + RUDirect',
      trace_step6: 'Default fallthrough',
      pac_note: '<code>FindProxyForURL</code> never calls <code>dnsResolve()</code>, preventing browser and OS freezes on local addresses.',
      mode_pac_title: 'Selective (Smart PAC)',
      mode_default_tag: 'Default',
      mode_pac_desc: 'Proxies only AI platforms, IDEs, developer registries (<code>npm</code>, <code>pypi</code>, <code>ghcr.io</code>), and custom domains. Domestic sites, <code>.ru</code>/<code>.рф</code>, YouTube, and Discord stay direct while Telegram uses local SOCKS5.',
      mode_tun_title: 'Full PC (Wintun TUN)',
      mode_tun_desc: 'Optional L3 Wintun adapter on Windows for CLI tools and child processes that ignore WinINet PAC rules, keeping LAN routes direct with <span class="tabular">4-step</span> driver self-healing on Windows 10/11.',
      ui_kicker: '03 · INTERFACE',
      ui_title: 'Native Win32 UI without Electron or WebView2',
      ui_sub: 'Rewritten in v4.2 from Wails/React to pure Go and Win32 GDI with ClearType. Binary size dropped from <span class="tabular">16.3&nbsp;MB</span> to <span class="tabular">~12.5&nbsp;MB</span>.',
      ui_tabs_aria: 'PixelTunnel UI screenshots',
      tab_ui_dark: 'Dark Carbon · #0A0A0A',
      tab_ui_light: 'Warm Paper · #F7F7F5',
      tab_ui_diag: 'Diagnostics 3.0 · X-Ray & AutoFix',
      cap_ui_dark: 'Main Win32 window in Dark Carbon (#0A0A0A, Russian desktop UI): live ASCII prism, PAC/TUN mode switch, exit country selector, and one-click Telegram SOCKS5 card.',
      cap_ui_light: 'Warm Paper (#F7F7F5) light theme: transport profile toggle and one-click Telegram SOCKS5 setup.',
      cap_ui_diag: 'Diagnostics 3.0: Antigravity, Gemini API, Claude & Telegram probes, X-Ray matrix, and AutoFix.',
      install_kicker: '04 · INSTALL & CLI',
      install_title: 'Installation, CLI &amp; checksum verification',
      install_sub: 'Works out of the box with free servers. Existing v3.1.0 PRO keys and custom domains migrate automatically.',
      install_tabs_aria: 'Operating system selection',
      tab_os_src: 'Build from source',
      win_step1: 'Download <code>PixelTunnel_v4.exe</code> from <a href="https://github.com/keenfolk1-lgtm/antigravity-unlocker/releases/latest" target="_blank" rel="noopener noreferrer">GitHub Releases</a>.',
      win_step2: 'Run the executable and click Start Tunnel. No license key required.',
      win_step3: 'Optionally verify the SHA-256 checksum in PowerShell:',
      unix_desc: 'Detects architecture (Apple Silicon / Intel / Linux x64 &amp; ARM64), downloads the binary, verifies <code>SHA256SUMS.txt</code>, and registers <code>pixeltunnel://</code>:',
      wsl_desc: 'Export proxy environment variables in PowerShell for Claude Code, Codex CLI, or Gemini CLI, or run <code>eval "$(pixeltunnel env)"</code> on Linux/macOS and WSL2:',
      wsl_note: 'On WSL2, the bridge listens only on the <code>vEthernet (WSL)</code> subnet (<code>172.16.0.0/12</code>) and never binds publicly to <code>0.0.0.0</code>.',
      src_desc: 'Requires only <strong>Go 1.26+</strong> (<code>CGO_ENABLED=0</code>). No C compiler or Node.js needed:',
      release_title: 'What changed in v4.2.6',
      rel_li1: 'Expanded Exit Country chip grid for 4+ regions (<code>AUTO</code>, <code>NL</code>, <code>AT</code>, <code>SE</code>, <code>FI</code>); eliminated false 5s PWP-5 jitter drops and preserved the last surviving live session.',
      rel_li2: 'Added upload <code>AckStallAge</code> guard, 36 KB MBB <code>PWP5-Mux</code> gating, <code>60/90s</code> sliding plain-HTTP idle deadlines, and live adoption of faster new servers (<code>ReevaluateManifestUpdate</code>).',
      rel_li3: 'Updated embedded offline manifest <code>embedded_nodes_v3.enc</code> to <code>v179606020</code> (<code>4.2.6</code>) and published <code>manifest/nodes_v3.enc</code> to <code>v179606021</code> (<code>NL</code>, <code>AT</code>, <code>SE</code>, <code>FI</code>).',
      rel_cta: 'Read full Changelog',
      faq_kicker: '05 · FAQ',
      faq_title: 'Frequently asked questions',
      faq_sub: 'Keys, Zapret coexistence, Windows SmartScreen, and reproducible builds.',
      faq_q1: 'Do I need a license key or subscription?',
      faq_a1: 'No. New paid keys are discontinued and free exit nodes work out of the box with no time limits. Legacy v3.1.0 PRO keys migrate automatically or via <code>pixeltunnel activate</code>.',
      faq_q2: 'Does PixelTunnel conflict with Zapret or GoodbyeDPI?',
      faq_a2: 'No. In Smart PAC mode, YouTube and Discord fall through to <code>DIRECT</code> by default. On startup, PixelTunnel detects <code>winws.exe</code> or WinDivert drivers and switches to <code>No-Split</code>.',
      faq_q3: 'Why does Windows Defender or SmartScreen show a warning?',
      faq_a3: 'The executable is not signed with a commercial EV certificate, so SmartScreen prompts on unknown <code>.exe</code> files. Verify the SHA-256 hash against <code>SHA256SUMS.txt</code> or build directly from <code>src/</code>.',
      faq_q4: 'How are source integrity and server manifests verified?',
      faq_a4: 'All client source code is open in <code>src/</code> and release binaries are compiled in pure Go. The node manifest (<code>nodes_v3.enc</code>) is verified using an embedded ECDSA P-256 public key and anti-rollback checks.',
      faq_q5: 'How can I support the free servers?',
      faq_a5: 'You can star the repository on GitHub or help cover node hosting costs on the donation page.',
      faq_donate_btn: 'Support free servers (ai.pixelstore.space/donate)',
      footer_releases: 'Releases',
      footer_donate: 'Donate',
      copied: 'Copied',
      copy_failed: 'Copy failed',
      pac_verdict_proxy: 'PROXY · PWP-5',
      pac_verdict_direct: 'DIRECT · Bypass',
      pac_err_empty: 'Enter a domain name or local IP address to evaluate.',
      pac_reason_private: 'Step 1 (Private / Plain): local or private literal ({rule}) always bypasses the proxy (DIRECT).',
      pac_reason_bypass: 'Step 2 (BuiltinSelfBypassDomains): matched {rule} — never routed back into the local proxy.',
      pac_reason_tld: 'Step 4 (ccTLD): domestic suffix ({rule}) always connects directly through your ISP.',
      pac_reason_ru_direct: 'Step 4 (RUDirectDomains): matched {rule} — stays DIRECT without proxy.',
      pac_reason_ai: 'Step 5 (AIAndIDEDomains): matched {rule} — routed via the Chrome uTLS proxy gateway.',
      pac_reason_default: 'Step 6 (Default DIRECT): not in AIAndIDEDomains; defaults to DIRECT (add to Custom Domains if needed).',
      prism_hint: 'click to refract',
      pwp_viz_aria: 'PWP-5 transport visualizer mode',
      pwp_tab_phantom: 'Phantom-TLS · Chrome uTLS',
      pwp_tab_hydra: '16 KB TSPU → Hydra-16',
      pwp_canvas_aria: 'PWP-5 packet stream across the 16 KB inspection boundary',
      pwp_spec_phantom: 'uTLS · Chrome ClientHello',
      pwp_spec_hydra: 'Hydra-16 · 2400 B shards',
      pwp_boundary: '16 KB TSPU',
      pwp_exit: 'PWP-5 EXIT',
      plate_zoom_aria: 'Inspect screenshot 1:1',
      dialog_close_aria: 'Close dialog',
      cmdk_trigger_aria: 'Open command palette and Smart PAC check (Ctrl+K)',
      cmdk_btn: 'Search',
      cmdk_dialog_title: 'Command palette and Smart PAC evaluator',
      cmdk_placeholder: 'Command, section, OS tab, or domain for Smart PAC...',
      cmdk_results_aria: 'Command results',
      cmdk_foot_nav: '↑↓ navigate · ↵ execute · ESC close',
      cmdk_foot_pac: 'Type any domain → Smart PAC',
      cmdk_group_pac: 'Live Smart PAC Evaluation',
      cmdk_group_sections: 'Page Sections',
      cmdk_group_tabs: 'Interface & OS Tabs',
      cmdk_group_presets: 'Smart PAC Presets',
      cmdk_group_actions: 'Actions & Controls',
      cmdk_empty: 'No matching commands. Type any domain (e.g. discord.com) to evaluate Smart PAC.',
      cmdk_pac_sub: 'Inspect in Smart PAC workbench · Step {step}',
      cmdk_act_theme: 'Toggle theme (Carbon Dark / Warm Paper)',
      cmdk_act_lang: 'Переключить язык на русский (RU)',
      cmdk_act_dl: 'Download PixelTunnel_v4.exe for Windows',
      cmdk_act_gh: 'Open GitHub repository',
      cmdk_act_changelog: 'Open Release Changelog',
      cmdk_act_prism: 'Pause / resume ASCII prism'
    }
  };

  let currentLang = document.documentElement.lang === 'en' ? 'en' : 'ru';
  let releaseSizeRaw = '12.5';

  function t(key) {
    return (I18N[currentLang] && I18N[currentLang][key]) || I18N.ru[key] || key;
  }

  function formatSize(mbStr, lang) {
    const clean = String(mbStr || '12.5');
    if (lang === 'en') {
      return `${clean.replace(',', '.')}\u00A0MB`;
    }
    return `${clean.replace('.', ',')}\u00A0МБ`;
  }

  // ---- Monospace Glyph Scramble (180ms, zero layout shift) ----
  const SCRAMBLE_GLYPHS = '01ABCDEFabcdef/:.-#*+';
  const scrambleRafs = new WeakMap();

  function scrambleText(el, targetText, durationMs = 180) {
    if (!el) return;
    const prevRaf = scrambleRafs.get(el);
    if (prevRaf) window.cancelAnimationFrame(prevRaf);

    if (reducedMotionMQ.matches || !targetText) {
      el.textContent = targetText;
      return;
    }

    const startMs = performance.now();
    const len = targetText.length;

    function tick(nowMs) {
      const progress = Math.min(1, (nowMs - startMs) / durationMs);
      if (progress >= 1) {
        el.textContent = targetText;
        scrambleRafs.delete(el);
        return;
      }
      const locked = Math.floor(progress * len);
      let out = targetText.slice(0, locked);
      for (let i = locked; i < len; i++) {
        const ch = targetText[i];
        if (ch === ' ' || ch === '·') {
          out += ch;
        } else {
          const gIdx = Math.floor((nowMs * 0.13 + i * 7) % SCRAMBLE_GLYPHS.length);
          out += SCRAMBLE_GLYPHS[gIdx];
        }
      }
      el.textContent = out;
      scrambleRafs.set(el, window.requestAnimationFrame(tick));
    }

    scrambleRafs.set(el, window.requestAnimationFrame(tick));
  }

  // ---- Two-state Theme Toggle ----
  function getResolvedTheme() {
    const attr = metaScheme ? metaScheme.getAttribute('content') : 'light dark';
    if (attr === 'dark') return 'dark';
    if (attr === 'light') return 'light';
    return darkMQ.matches ? 'dark' : 'light';
  }

  function applyThemeFromStorage() {
    let stored = null;
    try {
      stored = localStorage.getItem('color-scheme');
    } catch (_) {}
    if (stored === 'dark' || stored === 'light') {
      if (metaScheme) metaScheme.setAttribute('content', stored);
      document.documentElement.dataset.theme = stored;
    } else {
      if (metaScheme) metaScheme.setAttribute('content', 'light dark');
      delete document.documentElement.dataset.theme;
    }
  }

  const themeBtn = document.getElementById('theme-toggle');
  function commitThemeToggle() {
    const target = getResolvedTheme() === 'dark' ? 'light' : 'dark';
    const system = darkMQ.matches ? 'dark' : 'light';
    try {
      if (target !== system) {
        localStorage.setItem('color-scheme', target);
      } else {
        localStorage.removeItem('color-scheme');
      }
    } catch (_) {}
    applyThemeFromStorage();
    renderPrismFrame(prismState.lastTime);
    renderPwpVizFrame(pwpVizState.lastTime);
  }

  if (themeBtn) {
    themeBtn.addEventListener('click', () => {
      if (reducedMotionMQ.matches || typeof document.startViewTransition !== 'function') {
        commitThemeToggle();
        return;
      }
      const rect = themeBtn.getBoundingClientRect();
      const x = rect.left + rect.width / 2;
      const y = rect.top + rect.height / 2;
      const endRadius = Math.hypot(
        Math.max(x, window.innerWidth - x),
        Math.max(y, window.innerHeight - y)
      );
      const transition = document.startViewTransition(() => {
        commitThemeToggle();
      });
      transition.ready
        .then(() => {
          document.documentElement.animate(
            {
              clipPath: [
                `circle(0px at ${x}px ${y}px)`,
                `circle(${endRadius}px at ${x}px ${y}px)`
              ],
            },
            {
              duration: 420,
              easing: 'cubic-bezier(0.22, 1, 0.36, 1)',
              pseudoElement: '::view-transition-new(root)',
            }
          );
        })
        .catch(() => {});
    });
  }

  window.addEventListener('storage', (e) => {
    if (e.key === 'color-scheme') {
      applyThemeFromStorage();
      renderPrismFrame(prismState.lastTime);
      renderPwpVizFrame(pwpVizState.lastTime);
    } else if (e.key === 'pt-lang') {
      if (e.newValue === 'en' || e.newValue === 'ru') {
        applyLanguage(e.newValue, false);
      }
    }
  });

  darkMQ.addEventListener('change', () => {
    if (metaScheme && metaScheme.getAttribute('content') === 'light dark') {
      renderPrismFrame(prismState.lastTime);
      renderPwpVizFrame(pwpVizState.lastTime);
    }
  });

  // ---- Exact Canvas 2D Port of src/internal/ui/prism.go ----
  const PRISM_COLS = 45;
  const PRISM_ROWS = 13;
  const PRISM_CELL_W = 9.0;
  const PRISM_CELL_H = 14.0;
  const PRISM_VIRT_W = PRISM_COLS * PRISM_CELL_W;
  const PRISM_VIRT_H = PRISM_ROWS * PRISM_CELL_H;
  const PRISM_RAMP = ' .,:;~-+*rvcxznuwqpbd0OQWD8%$#@';

  const DARK_STOPS = [
    [49, 134, 255],
    [116, 155, 255],
    [0, 185, 92],
    [251, 188, 4],
    [252, 65, 61],
    [116, 155, 255],
  ];

  const LIGHT_STOPS = [
    [29, 78, 216],
    [2, 132, 199],
    [4, 120, 87],
    [217, 119, 6],
    [220, 38, 38],
    [29, 78, 216],
  ];

  function buildAntigravityPolygon() {
    let curX = 21.751;
    let curY = 22.607;
    const segs = [
      { rel: true, x1: 1.34, y1: 1.005, x2: 3.35, y2: 0.335, x: 1.508, y: -1.508 },
      { rel: false, x1: 17.73, y1: 15.74, x2: 18.904, y2: 1.0, x: 12.037, y: 1.0 },
      { rel: false, x1: 5.17, y1: 1.0, x2: 6.342, y2: 15.74, x: 0.815, y: 21.1 },
      { rel: true, x1: -2.01, y1: 2.009, x2: 0.167, y2: 2.511, x: 1.507, y: 1.506 },
      { rel: true, x1: 5.192, y1: -3.517, x2: 4.857, y2: -9.714, x: 9.715, y: -9.714 },
      { rel: true, x1: 4.857, y1: 0.0, x2: 4.522, y2: 6.197, x: 9.714, y: 9.715 },
    ];
    const steps = 28;
    const poly = [[curX, curY]];
    for (const sg of segs) {
      const cx1 = sg.rel ? curX + sg.x1 : sg.x1;
      const cy1 = sg.rel ? curY + sg.y1 : sg.y1;
      const cx2 = sg.rel ? curX + sg.x2 : sg.x2;
      const cy2 = sg.rel ? curY + sg.y2 : sg.y2;
      const ex = sg.rel ? curX + sg.x : sg.x;
      const ey = sg.rel ? curY + sg.y : sg.y;
      for (let i = 1; i <= steps; i++) {
        const u = i / steps;
        const mt = 1.0 - u;
        const mt2 = mt * mt;
        const t2 = u * u;
        poly.push([
          mt2 * mt * curX + 3.0 * mt2 * u * cx1 + 3.0 * mt * t2 * cx2 + t2 * u * ex,
          mt2 * mt * curY + 3.0 * mt2 * u * cy1 + 3.0 * mt * t2 * cy2 + t2 * u * ey,
        ]);
      }
      curX = ex;
      curY = ey;
    }
    return poly;
  }

  function pointInPolygon(px, py, poly) {
    let inside = false;
    for (let i = 0, j = poly.length - 1; i < poly.length; j = i++) {
      const [xi, yi] = poly[i];
      const [xj, yj] = poly[j];
      if (((yi > py) !== (yj > py)) && (px < ((xj - xi) * (py - yi)) / (yj - yi + 1e-12) + xi)) {
        inside = !inside;
      }
    }
    return inside;
  }

  const prismMask = new Float64Array(PRISM_COLS * PRISM_ROWS);
  (() => {
    const poly = buildAntigravityPolygon();
    const fitSize = Math.min(PRISM_VIRT_W * 0.66, PRISM_VIRT_H * 0.72);
    const scale = fitSize / 24.0;
    const offX = (PRISM_VIRT_W - 24.0 * scale) * 0.5;
    const offY = (PRISM_VIRT_H - 24.0 * scale) * 0.22;
    for (let r = 0; r < PRISM_ROWS; r++) {
      for (let c = 0; c < PRISM_COLS; c++) {
        let sum = 0.0;
        for (let sy = 0; sy < 2; sy++) {
          const py = r * PRISM_CELL_H + (sy + 0.5) * (PRISM_CELL_H * 0.5);
          const svgY = (py - offY) / scale;
          for (let sx = 0; sx < 2; sx++) {
            const px = c * PRISM_CELL_W + (sx + 0.5) * (PRISM_CELL_W * 0.5);
            const svgX = (px - offX) / scale;
            if (pointInPolygon(svgX, svgY, poly)) sum += 1.0;
          }
        }
        prismMask[r * PRISM_COLS + c] = sum * 0.25;
      }
    }
  })();

  function prismHash2(ix, iy) {
    let n = (Math.imul(ix, 374761393) + Math.imul(iy, 668265263)) | 0;
    n = Math.imul(n ^ (n >>> 13), 1274126177) | 0;
    const u = (n ^ (n >>> 16)) >>> 0;
    return u / 4294967295.0;
  }

  function prismNoise2(x, y) {
    const ix = Math.floor(x) | 0;
    const iy = Math.floor(y) | 0;
    const fx = x - ix;
    const fy = y - iy;
    const ux = fx * fx * (3.0 - 2.0 * fx);
    const uy = fy * fy * (3.0 - 2.0 * fy);
    const a = prismHash2(ix, iy);
    const b = prismHash2((ix + 1) | 0, iy);
    const c = prismHash2(ix, (iy + 1) | 0);
    const d = prismHash2((ix + 1) | 0, (iy + 1) | 0);
    return a + (b - a) * ux + (c - a) * uy + (a - b - c + d) * ux * uy;
  }

  function sampleRamp(stops, phase) {
    const wrapped = phase - Math.floor(phase);
    const count = stops.length;
    const u = wrapped * (count - 1);
    const idx = Math.max(0, Math.min(count - 2, Math.floor(u)));
    const f = u - idx;
    const s0 = stops[idx];
    const s1 = stops[idx + 1];
    const r = Math.round(s0[0] + (s1[0] - s0[0]) * f);
    const g = Math.round(s0[1] + (s1[1] - s0[1]) * f);
    const b = Math.round(s0[2] + (s1[2] - s0[2]) * f);
    return `rgb(${r},${g},${b})`;
  }

  const prismCanvas = document.getElementById('prism-canvas');
  const prismCard = document.getElementById('prism-card');
  const prismChamber = document.getElementById('prism-chamber');
  const stateSwitcher = document.getElementById('state-switcher');
  const heroAmbient = document.getElementById('hero-ambient');
  const prismPauseBtn = document.getElementById('prism-pause');
  const prismPauseLabel = document.getElementById('prism-pause-label');
  const prismStatusText = document.getElementById('prism-status-text');
  const prismEngineProfile = document.getElementById('prism-engine-profile');
  const prismTiltReadout = document.getElementById('prism-tilt-readout');

  const prismState = {
    mode: 'connected',
    paused: reducedMotionMQ.matches,
    inView: true,
    pointerActive: false,
    ptrX: 0.5,
    ptrY: 0.5,
    lastTime: 0.85,
    rafId: 0,
    rippleActive: false,
    rippleX: 0.5,
    rippleY: 0.5,
    rippleStartMs: 0,
  };

  function renderPrismFrame(simSeconds, nowMs = performance.now()) {
    if (!prismCanvas) return;
    const ctx = prismCanvas.getContext('2d');
    if (!ctx) return;

    const rect = prismCanvas.getBoundingClientRect();
    const cssW = rect.width || 405;
    const cssH = rect.height || 182;
    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    const targetW = Math.round(cssW * dpr);
    const targetH = Math.round(cssH * dpr);
    if (prismCanvas.width !== targetW || prismCanvas.height !== targetH) {
      prismCanvas.width = targetW;
      prismCanvas.height = targetH;
    }

    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, cssW, cssH);

    const dark = getResolvedTheme() === 'dark';
    const stops = dark ? DARK_STOPS : LIGHT_STOPS;
    const specColor = dark ? '#F4F8FA' : '#141413';

    const drawScale = Math.min(cssH / PRISM_VIRT_H, cssW / PRISM_VIRT_W);
    const cellW = PRISM_CELL_W * drawScale;
    const cellH = PRISM_CELL_H * drawScale;
    const originX = (cssW - PRISM_VIRT_W * drawScale) * 0.5;
    const originY = (cssH - PRISM_VIRT_H * drawScale) * 0.5;

    const isConnected = prismState.mode === 'connected';
    const isConnecting = prismState.mode === 'connecting';
    const simT = (!isConnected && !isConnecting) ? 1.15 : simSeconds;
    const tiltX = prismState.pointerActive ? (prismState.ptrX - 0.5) * 1.4 : 0.0;
    const tiltY = prismState.pointerActive ? (prismState.ptrY - 0.5) * 1.4 : 0.0;

    let rippleAge = -1;
    if (prismState.rippleActive) {
      rippleAge = (nowMs - prismState.rippleStartMs) / 1000;
      if (rippleAge >= 0.95 || reducedMotionMQ.matches) {
        prismState.rippleActive = false;
        rippleAge = -1;
      }
    }
    const rippleRadius = rippleAge >= 0 ? rippleAge * 1.45 : 0;
    const rippleFade = rippleAge >= 0 ? Math.max(0, 1 - rippleAge / 0.95) : 0;

    if (prismTiltReadout) {
      const sx = tiltX >= 0 ? `+${tiltX.toFixed(2)}` : tiltX.toFixed(2);
      const sy = tiltY >= 0 ? `+${tiltY.toFixed(2)}` : tiltY.toFixed(2);
      prismTiltReadout.textContent = `t=${simT.toFixed(2)}s · Δ(${sx}, ${sy})`;
    }

    const fontPx = Math.max(10, Math.round(12.2 * drawScale));
    ctx.font = `700 ${fontPx}px "JetBrains Mono", "Cascadia Mono", Consolas, monospace`;
    ctx.textAlign = 'center';
    ctx.textBaseline = 'middle';

    const rampLen = PRISM_RAMP.length;

    for (let r = 0; r < PRISM_ROWS; r++) {
      const ny = r / (PRISM_ROWS - 1);
      const cy = originY + (r + 0.5) * cellH;
      for (let c = 0; c < PRISM_COLS; c++) {
        const cov = prismMask[r * PRISM_COLS + c];
        if (cov <= 0.08) continue;

        const nx = c / (PRISM_COLS - 1);
        const cx = originX + (c + 0.5) * cellW;
        const flowN = prismNoise2(c * 0.24 - simT * 0.65, r * 0.34 + simT * 0.9);
        let rippleBand = 0;
        if (rippleAge >= 0) {
          const dist = Math.hypot((nx - prismState.rippleX) * 1.65, ny - prismState.rippleY);
          rippleBand = Math.exp(-Math.pow((dist - rippleRadius) * 7.5, 2)) * rippleFade;
        }
        const wave = Math.sin((nx * 4.4 + ny * 2.8 + tiltX + tiltY) * 1.6 - simT * 2.1 + flowN * 1.4 + rippleBand * 1.6);
        const crest = Math.min(1.0, (wave > 0 ? wave * wave * wave : 0.0) + rippleBand * 0.55);

        let ch = ' ';
        let col = specColor;

        if (!isConnected && !isConnecting) {
          const idleLum = Math.max(0.26, Math.min(0.86, cov * (0.42 + flowN * 0.22 + crest * 0.24)));
          const idx = Math.floor(idleLum * (rampLen - 1));
          ch = PRISM_RAMP[idx];
          if (rippleBand > 0.25) {
            col = sampleRamp(stops, nx + rippleBand * 0.6);
          } else if (dark) {
            const sh = Math.round(66.0 + idleLum * 48.0);
            col = `rgb(${sh},${sh},${sh + 4})`;
          } else {
            const sh = Math.round(170.0 - idleLum * 48.0);
            col = `rgb(${sh},${sh},${sh - 5})`;
          }
        } else if (isConnecting) {
          const scanY = 1.0 - ((simT * 1.35) % 1.25);
          const scanBand = Math.max(0.0, 1.0 - Math.abs(ny - scanY) * 5.2);
          const lum = Math.min(1.0, cov * (0.35 + scanBand * 0.65 + flowN * 0.15 + rippleBand * 0.35));
          const idx = Math.min(rampLen - 1, Math.floor(lum * (rampLen - 1)));
          ch = PRISM_RAMP[idx];
          col = (scanBand > 0.55 || rippleBand > 0.55) ? specColor : sampleRamp(stops, nx + ny + simT * 0.6 + rippleBand * 0.5);
        } else {
          const oLum = Math.min(1.0, cov * (0.50 + flowN * 0.28 + crest * 0.34));
          const rIdx = Math.min(rampLen - 1, Math.max(2, Math.floor(oLum * (rampLen - 1))));
          ch = PRISM_RAMP[rIdx];
          if ((crest > 0.72 && cov > 0.75) || rippleBand > 0.62) {
            col = specColor;
          } else {
            const phase = nx * 0.85 + ny * 0.45 + tiltX * 0.25 - simT * 0.28 + flowN * 0.22 + rippleBand * 0.65;
            col = sampleRamp(stops, phase);
          }
        }

        if (ch === ' ') continue;
        ctx.fillStyle = col;
        ctx.fillText(ch, cx, cy);
      }
    }
  }

  function updatePrismUI(animate = false) {
    if (!prismCard) return;
    prismCard.dataset.state = prismState.mode;
    prismCard.classList.toggle('is-paused', prismState.paused);

    const stateIndex = prismState.mode === 'connecting' ? 1 : (prismState.mode === 'idle' ? 2 : 0);
    if (stateSwitcher) {
      stateSwitcher.style.setProperty('--active-idx', String(stateIndex));
    }

    let profileLabel = 'Phantom-TLS';
    if (prismState.mode === 'connected') {
      prismStatusText.textContent = t('prism_status_connected');
      profileLabel = 'Phantom-TLS';
    } else if (prismState.mode === 'connecting') {
      prismStatusText.textContent = t('prism_status_connecting');
      profileLabel = 'Hydra-16 / PWP-5';
    } else {
      prismStatusText.textContent = t('prism_status_idle');
      profileLabel = 'Smart PAC · Ready';
    }
    if (prismEngineProfile) {
      if (animate) scrambleText(prismEngineProfile, profileLabel, 180);
      else prismEngineProfile.textContent = profileLabel;
    }

    if (prismPauseLabel && prismPauseBtn) {
      prismPauseLabel.textContent = prismState.paused ? t('prism_play') : t('prism_pause');
      prismPauseBtn.setAttribute('aria-pressed', String(prismState.paused));
      prismPauseBtn.setAttribute('aria-label', prismState.paused ? t('prism_play_aria') : t('prism_pause_aria'));
    }
  }

  let prismStartMs = 0;
  function prismLoop(nowMs) {
    const idleStopped = prismState.mode === 'idle' && !prismState.rippleActive;
    if (prismState.paused || !prismState.inView || document.hidden || idleStopped) {
      prismState.rafId = 0;
      renderPrismFrame(prismState.lastTime, nowMs);
      return;
    }
    if (!prismStartMs) prismStartMs = nowMs;
    const elapsed = (nowMs - prismStartMs) / 1000 + 0.85;
    prismState.lastTime = elapsed;
    renderPrismFrame(elapsed, nowMs);
    prismState.rafId = window.requestAnimationFrame(prismLoop);
  }

  function ensurePrismLoop() {
    const idleStopped = prismState.mode === 'idle' && !prismState.rippleActive;
    if (prismState.paused || !prismState.inView || document.hidden || idleStopped) {
      if (prismState.rafId) {
        window.cancelAnimationFrame(prismState.rafId);
        prismState.rafId = 0;
      }
      renderPrismFrame(prismState.lastTime, performance.now());
      return;
    }
    if (!prismState.rafId) {
      prismStartMs = performance.now() - (prismState.lastTime - 0.85) * 1000;
      prismState.rafId = window.requestAnimationFrame(prismLoop);
    }
  }

  function triggerPrismRipple(nx = 0.5, ny = 0.5) {
    if (prismState.paused || reducedMotionMQ.matches || !prismState.inView || document.hidden) {
      return;
    }
    prismState.rippleX = Math.max(0, Math.min(1, nx));
    prismState.rippleY = Math.max(0, Math.min(1, ny));
    prismState.rippleStartMs = performance.now();
    prismState.rippleActive = true;
    ensurePrismLoop();
  }

  if (prismCanvas) {
    prismCanvas.addEventListener('click', (e) => {
      const r = prismCanvas.getBoundingClientRect();
      const nx = r.width ? (e.clientX - r.left) / r.width : 0.5;
      const ny = r.height ? (e.clientY - r.top) / r.height : 0.5;
      triggerPrismRipple(nx, ny);
    });
    prismCanvas.addEventListener('keydown', (e) => {
      if (e.key === 'Enter' || e.key === ' ') {
        e.preventDefault();
        triggerPrismRipple(0.5, 0.5);
      }
    });
  }

  reducedMotionMQ.addEventListener('change', (e) => {
    prismState.paused = e.matches;
    updatePrismUI();
    ensurePrismLoop();
  });

  if (prismChamber) {
    prismChamber.addEventListener('pointermove', (e) => {
      const r = prismChamber.getBoundingClientRect();
      if (!r.width || !r.height) return;
      prismState.pointerActive = true;
      prismState.ptrX = Math.max(0, Math.min(1, (e.clientX - r.left) / r.width));
      prismState.ptrY = Math.max(0, Math.min(1, (e.clientY - r.top) / r.height));
      prismChamber.style.setProperty('--px', `${(prismState.ptrX * 100).toFixed(1)}%`);
      prismChamber.style.setProperty('--py', `${(prismState.ptrY * 100).toFixed(1)}%`);
      if (heroAmbient) {
        heroAmbient.style.setProperty('--prism-x', `${(62 + prismState.ptrX * 26).toFixed(1)}%`);
        heroAmbient.style.setProperty('--prism-y', `${(34 + prismState.ptrY * 24).toFixed(1)}%`);
      }
      if (prismState.paused || prismState.mode === 'idle') {
        renderPrismFrame(prismState.lastTime);
      }
    });
    prismChamber.addEventListener('pointerleave', () => {
      prismState.pointerActive = false;
      prismChamber.style.setProperty('--px', '50%');
      prismChamber.style.setProperty('--py', '45%');
      if (heroAmbient) {
        heroAmbient.style.setProperty('--prism-x', '76%');
        heroAmbient.style.setProperty('--prism-y', '46%');
      }
      if (prismState.paused || prismState.mode === 'idle') {
        renderPrismFrame(prismState.lastTime);
      }
    });

    if ('IntersectionObserver' in window) {
      const io = new IntersectionObserver((entries) => {
        prismState.inView = entries[0]?.isIntersecting ?? true;
        ensurePrismLoop();
      }, { threshold: 0.05 });
      io.observe(prismChamber);
    }
  }

  if (prismPauseBtn) {
    prismPauseBtn.addEventListener('click', () => {
      prismState.paused = !prismState.paused;
      updatePrismUI();
      ensurePrismLoop();
    });
  }

  for (const btn of document.querySelectorAll('[data-prism-state]')) {
    btn.addEventListener('click', () => {
      prismState.mode = btn.dataset.prismState;
      for (const peer of document.querySelectorAll('[data-prism-state]')) {
        peer.setAttribute('aria-pressed', String(peer === btn));
      }
      updatePrismUI(true);
      ensurePrismLoop();
    });
  }

  document.addEventListener('visibilitychange', () => {
    ensurePrismLoop();
    ensurePwpVizLoop();
  });
  window.addEventListener('resize', () => {
    renderPrismFrame(prismState.lastTime);
    renderPwpVizFrame(pwpVizState.lastTime);
  }, { passive: true });

  // ---- Magnetic Cursor Pull (±3px clamped, desktop fine pointer only) ----
  const magneticButtons = [
    document.getElementById('hero-download-btn'),
    document.getElementById('hero-unix-btn'),
  ].filter(Boolean);

  if (window.matchMedia('(hover: hover) and (pointer: fine)').matches && !reducedMotionMQ.matches) {
    for (const btn of magneticButtons) {
      btn.addEventListener('pointermove', (e) => {
        if (reducedMotionMQ.matches) return;
        const rect = btn.getBoundingClientRect();
        if (!rect.width || !rect.height) return;
        const dx = Math.max(-3, Math.min(3, ((e.clientX - (rect.left + rect.width * 0.5)) / (rect.width * 0.5)) * 3));
        const dy = Math.max(-3, Math.min(3, ((e.clientY - (rect.top + rect.height * 0.5)) / (rect.height * 0.5)) * 3));
        btn.style.transform = `translate3d(${dx.toFixed(2)}px, ${dy.toFixed(2)}px, 0)`;
      }, { passive: true });
      const resetMagnetic = () => {
        btn.style.transform = '';
      };
      btn.addEventListener('pointerleave', resetMagnetic);
      btn.addEventListener('pointerdown', resetMagnetic);
    }
  }

  reducedMotionMQ.addEventListener('change', (e) => {
    if (e.matches) {
      for (const btn of magneticButtons) btn.style.transform = '';
    }
    ensurePwpVizLoop();
  });

  // ---- Live PWP-5 Transport Visualizer (#features Row 02) ----
  const pwpViz = document.getElementById('pwp-viz');
  const pwpVizCanvas = document.getElementById('pwp-viz-canvas');
  const pwpVizSpec = document.getElementById('pwp-viz-spec');
  const pwpModeButtons = Array.from(document.querySelectorAll('[data-pwp-mode]'));
  const pwpVizState = {
    mode: 'phantom',
    inView: false,
    lastTime: 1.2,
    rafId: 0,
  };

  function updatePwpVizUI(animate = false) {
    if (!pwpViz) return;
    pwpViz.dataset.mode = pwpVizState.mode;
    for (const btn of pwpModeButtons) {
      btn.setAttribute('aria-selected', String(btn.dataset.pwpMode === pwpVizState.mode));
    }
    if (pwpVizSpec) {
      const label = pwpVizState.mode === 'hydra' ? t('pwp_spec_hydra') : t('pwp_spec_phantom');
      if (animate) scrambleText(pwpVizSpec, label, 180);
      else pwpVizSpec.textContent = label;
    }
  }

  function renderPwpVizFrame(simSeconds) {
    if (!pwpVizCanvas) return;
    const ctx = pwpVizCanvas.getContext('2d');
    if (!ctx) return;

    const rect = pwpVizCanvas.getBoundingClientRect();
    const cssW = rect.width || 640;
    const cssH = 88;
    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    const targetW = Math.round(cssW * dpr);
    const targetH = Math.round(cssH * dpr);
    if (pwpVizCanvas.width !== targetW || pwpVizCanvas.height !== targetH) {
      pwpVizCanvas.width = targetW;
      pwpVizCanvas.height = targetH;
    }

    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, cssW, cssH);

    const dark = getResolvedTheme() === 'dark';
    const borderCol = dark ? '#262626' : '#E3E3DD';
    const borderStrong = dark ? '#3D3D3D' : '#C4C4BC';
    const surfaceCol = dark ? '#131313' : '#FFFFFF';
    const mutedCol = dark ? '#A3A3A3' : '#575753';
    const inkCol = dark ? '#FAFAFA' : '#141413';
    const okCol = dark ? '#34D399' : '#047857';
    const okSoft = dark ? 'rgba(52, 211, 153, 0.16)' : 'rgba(4, 120, 87, 0.11)';
    const accentCol = dark ? '#60A5FA' : '#1D4ED8';
    const accentSoft = dark ? 'rgba(96, 165, 250, 0.18)' : 'rgba(29, 78, 216, 0.11)';
    const warnCol = dark ? '#FBBF24' : '#B45309';

    const leftPad = 14;
    const rightPad = 14;
    const splitX = Math.round(cssW * 0.24);
    const tspuX = Math.round(cssW * 0.58);
    const endX = cssW - rightPad - 78;
    const midY = cssH * 0.52;

    // 16 KB TSPU inspection boundary line
    ctx.save();
    ctx.strokeStyle = pwpVizState.mode === 'hydra' ? accentCol : warnCol;
    ctx.lineWidth = 1;
    ctx.setLineDash([4, 3]);
    ctx.beginPath();
    ctx.moveTo(tspuX, 16);
    ctx.lineTo(tspuX, cssH - 8);
    ctx.stroke();
    ctx.restore();

    ctx.font = '600 10px "JetBrains Mono", "Cascadia Mono", Consolas, monospace';
    ctx.textAlign = 'center';
    ctx.textBaseline = 'middle';
    ctx.fillStyle = pwpVizState.mode === 'hydra' ? accentCol : warnCol;
    ctx.fillText(t('pwp_boundary'), tspuX, 10);

    // Endpoint tags
    ctx.textAlign = 'left';
    ctx.fillStyle = mutedCol;
    ctx.fillText('CLIENT', leftPad, 14);
    ctx.textAlign = 'right';
    ctx.fillText(t('pwp_exit'), cssW - rightPad, 14);

    if (pwpVizState.mode === 'phantom') {
      // Single encapsulated Chrome uTLS lane
      ctx.strokeStyle = borderStrong;
      ctx.lineWidth = 1.5;
      ctx.beginPath();
      ctx.moveTo(leftPad, midY);
      ctx.lineTo(cssW - rightPad, midY);
      ctx.stroke();

      const blockW = Math.min(118, Math.max(82, cssW * 0.17));
      const blockH = 24;
      const span = cssW - rightPad - leftPad - blockW;
      for (let i = 0; i < 3; i++) {
        const phase = (simSeconds * 0.24 + i / 3) % 1;
        const bx = leftPad + phase * span;
        const by = midY - blockH * 0.5;
        ctx.fillStyle = surfaceCol;
        ctx.fillRect(bx, by, blockW, blockH);
        ctx.fillStyle = okSoft;
        ctx.fillRect(bx, by, blockW, blockH);
        ctx.strokeStyle = okCol;
        ctx.lineWidth = 1;
        ctx.strokeRect(bx + 0.5, by + 0.5, blockW - 1, blockH - 1);

        ctx.fillStyle = inkCol;
        ctx.textAlign = 'center';
        ctx.fillText('uTLS · Chrome', bx + blockW * 0.5, midY + 0.5);
      }
    } else {
      // Hydra-16: 1 incoming stream -> 4 synchronized 2400 B shard lanes crossing 16 KB TSPU boundary
      const laneOffsets = [-21, -7, 7, 21];
      ctx.strokeStyle = borderStrong;
      ctx.lineWidth = 1.5;
      ctx.beginPath();
      ctx.moveTo(leftPad, midY);
      ctx.lineTo(splitX, midY);
      ctx.stroke();

      for (const dy of laneOffsets) {
        ctx.strokeStyle = borderCol;
        ctx.lineWidth = 1;
        ctx.beginPath();
        ctx.moveTo(splitX, midY);
        ctx.lineTo(splitX + 26, midY + dy);
        ctx.lineTo(endX, midY + dy);
        ctx.lineTo(cssW - rightPad, midY);
        ctx.stroke();
      }

      // Incoming frame indicator before shard manifold
      const inPhase = (simSeconds * 0.55) % 1;
      const inX = leftPad + inPhase * Math.max(18, splitX - leftPad - 46);
      ctx.fillStyle = surfaceCol;
      ctx.fillRect(inX, midY - 10, 42, 20);
      ctx.strokeStyle = inkCol;
      ctx.lineWidth = 1;
      ctx.strokeRect(inX + 0.5, midY - 9.5, 41, 19);
      ctx.fillStyle = inkCol;
      ctx.textAlign = 'center';
      ctx.fillText('TLS', inX + 21, midY + 0.5);

      // 4 synchronized 2400 B shard lanes
      const shardW = 48;
      const shardH = 12;
      const laneStart = splitX + 24;
      const laneSpan = Math.max(60, endX - laneStart - shardW);
      laneOffsets.forEach((dy, laneIdx) => {
        for (let k = 0; k < 2; k++) {
          const p = (simSeconds * 0.34 + k * 0.5 + laneIdx * 0.11) % 1;
          const sx = laneStart + p * laneSpan;
          const sy = midY + dy - shardH * 0.5;
          ctx.fillStyle = surfaceCol;
          ctx.fillRect(sx, sy, shardW, shardH);
          ctx.fillStyle = accentSoft;
          ctx.fillRect(sx, sy, shardW, shardH);
          ctx.strokeStyle = accentCol;
          ctx.lineWidth = 1;
          ctx.strokeRect(sx + 0.5, sy + 0.5, shardW - 1, shardH - 1);

          ctx.fillStyle = inkCol;
          ctx.font = '600 9px "JetBrains Mono", "Cascadia Mono", Consolas, monospace';
          ctx.textAlign = 'center';
          ctx.fillText('2400 B', sx + shardW * 0.5, midY + dy + 0.5);
        }
      });

      // Lane active indicator dot at right merge
      ctx.fillStyle = accentCol;
      ctx.fillRect(endX + 4, midY - 4, 8, 8);
    }
  }

  let pwpStartMs = 0;
  function pwpVizLoop(nowMs) {
    if (reducedMotionMQ.matches || !pwpVizState.inView || document.hidden) {
      pwpVizState.rafId = 0;
      renderPwpVizFrame(pwpVizState.lastTime);
      return;
    }
    if (!pwpStartMs) pwpStartMs = nowMs;
    const elapsed = (nowMs - pwpStartMs) / 1000 + 1.2;
    pwpVizState.lastTime = elapsed;
    renderPwpVizFrame(elapsed);
    pwpVizState.rafId = window.requestAnimationFrame(pwpVizLoop);
  }

  function ensurePwpVizLoop() {
    if (reducedMotionMQ.matches || !pwpVizState.inView || document.hidden) {
      if (pwpVizState.rafId) {
        window.cancelAnimationFrame(pwpVizState.rafId);
        pwpVizState.rafId = 0;
      }
      renderPwpVizFrame(pwpVizState.lastTime);
      return;
    }
    if (!pwpVizState.rafId) {
      pwpStartMs = performance.now() - (pwpVizState.lastTime - 1.2) * 1000;
      pwpVizState.rafId = window.requestAnimationFrame(pwpVizLoop);
    }
  }

  if (pwpViz) {
    for (const btn of pwpModeButtons) {
      btn.addEventListener('click', () => {
        pwpVizState.mode = btn.dataset.pwpMode || 'phantom';
        updatePwpVizUI(true);
        renderPwpVizFrame(pwpVizState.lastTime);
      });
    }
    const pwpTablist = pwpViz.querySelector('[role="tablist"]');
    if (pwpTablist) {
      pwpTablist.addEventListener('keydown', (e) => {
        if (e.key === 'ArrowRight' || e.key === 'ArrowLeft') {
          e.preventDefault();
          const idx = pwpModeButtons.indexOf(document.activeElement);
          const next = pwpModeButtons[(idx + 1) % pwpModeButtons.length];
          if (next) {
            pwpVizState.mode = next.dataset.pwpMode || 'phantom';
            updatePwpVizUI(true);
            next.focus({ preventScroll: true });
            renderPwpVizFrame(pwpVizState.lastTime);
          }
        }
      });
    }
    if ('IntersectionObserver' in window) {
      const pwpIo = new IntersectionObserver((entries) => {
        pwpVizState.inView = entries[0]?.isIntersecting ?? false;
        ensurePwpVizLoop();
      }, { threshold: 0.05 });
      pwpIo.observe(pwpViz);
    }
  }

  // ---- Cursor-Aware 1px Border Spotlight + 3D Plate Glass Sheen ----
  if (window.matchMedia('(hover: hover) and (pointer: fine)').matches && !reducedMotionMQ.matches) {
    for (const surface of document.querySelectorAll('.spotlight-surface')) {
      surface.addEventListener('pointermove', (e) => {
        const rect = surface.getBoundingClientRect();
        surface.style.setProperty('--mouse-x', `${e.clientX - rect.left}px`);
        surface.style.setProperty('--mouse-y', `${e.clientY - rect.top}px`);
      }, { passive: true });
    }

    for (const plate of document.querySelectorAll('.plate-canvas')) {
      let plateRaf = 0;
      plate.addEventListener('pointermove', (e) => {
        if (plateRaf) return;
        plateRaf = window.requestAnimationFrame(() => {
          plateRaf = 0;
          const rect = plate.getBoundingClientRect();
          if (!rect.width || !rect.height) return;
          const nx = Math.max(0, Math.min(1, (e.clientX - rect.left) / rect.width));
          const ny = Math.max(0, Math.min(1, (e.clientY - rect.top) / rect.height));
          const rx = (0.5 - ny) * 3.8;
          const ry = (nx - 0.5) * 3.8;
          const gpx = (0.5 - nx) * 12;
          const gpy = (0.5 - ny) * 12;
          plate.style.setProperty('--tilt-rx', `${rx.toFixed(2)}deg`);
          plate.style.setProperty('--tilt-ry', `${ry.toFixed(2)}deg`);
          plate.style.setProperty('--grid-px', `${gpx.toFixed(1)}px`);
          plate.style.setProperty('--grid-py', `${gpy.toFixed(1)}px`);
          plate.style.setProperty('--sheen-x', `${(nx * 100).toFixed(1)}%`);
          plate.style.setProperty('--sheen-y', `${(ny * 100).toFixed(1)}%`);
        });
      }, { passive: true });

      plate.addEventListener('pointerleave', () => {
        if (plateRaf) {
          window.cancelAnimationFrame(plateRaf);
          plateRaf = 0;
        }
        plate.style.setProperty('--tilt-rx', '0deg');
        plate.style.setProperty('--tilt-ry', '0deg');
        plate.style.setProperty('--grid-px', '0px');
        plate.style.setProperty('--grid-py', '0px');
      });
    }
  }

  // ---- Exact Smart PAC v4 Route Evaluator (1:1 src/internal/pac/pac.go + src/internal/config/domains.go) ----
  const PAC_PROXY_CHAIN = 'PROXY 127.0.0.1:17890; SOCKS5 127.0.0.1:17891';
  const SELF_BYPASS = ['localhost', 'localhost.localdomain', 'pixelstore.space'];
  const RU_DIRECT = [
    'gosuslugi.ru', 'sberbank.ru', 'online.sberbank.ru', 'tbank.ru', 'tinkoff.ru',
    'vtb.ru', 'alfabank.ru', 'yandex.ru', 'ya.ru', 'vk.com', 'ozon.ru',
    'wildberries.ru', 'avito.ru', 'kinopoisk.ru', 'rzd.ru', 'nalog.gov.ru', 'mos.ru'
  ];
  const AI_AND_IDE = [
    // Google Antigravity
    'antigravity.google', 'antigravity-unleash.goog', 'antigravity-unlocker.pages.dev', 'antigravity.dev',
    'daily-cloudcode-pa.googleapis.com', 'cloudcode-pa.googleapis.com', 'cloudaicompanion.googleapis.com',
    'daily-cloud-pa.clients6.google.com', 'aicode.googleapis.com',

    // Google AI Studio, Gemini & Auth
    'accounts.youtube.com', 'challenges.cloudflare.com', 'auth.openai.com', 'auth0.openai.com',
    'clerk.com', 'workos.com', 'aistudio.google.com', 'ai.studio', 'aistudio.google',
    'makersuite.google.com', 'alkalimakersuite-pa.clients6.google.com',
    'alkalimakersuiteapplets.pa.clients6.google.com', 'webchannel-alkalimakersuite-pa.clients6.google.com',
    'generativelanguage.googleapis.com', 'gemini.google.com', 'gemini.google',
    'geminiweb-pa.clients6.google.com',
    'notebooklm.google.com', 'notebooklm.google', 'colab.research.google.com', 'colab.google',
    'labs.google', 'deepmind.google', 'ai.google', 'ai.google.dev', 'jules.google', 'firebase.studio',
    'accounts.google.com', 'oauth2.googleapis.com', 'googleapis.com', 'gstatic.com',
    'googleusercontent.com', 'usercontent.goog', 'run.app', 'web.app', 'firebaseapp.com',
    'appspot.com', 'withgoogle.com', 'google.dev', 'apis.google.com',

    // Anthropic / Claude
    'anthropic.com', 'claude.ai', 'claude.com',

    // OpenAI / ChatGPT / Codex
    'openai.com', 'chatgpt.com', 'oaistatic.com', 'oaiusercontent.com', 'auth0.com',

    // Cursor / Windsurf / Codeium
    'cursor.sh', 'cursor.com', 'api2.cursor.sh', 'windsurf.com', 'codeium.com',

    // MCP & Developer Package Registries
    'github.com', 'api.github.com', 'raw.githubusercontent.com', 'githubusercontent.com',
    'ghcr.io', 'npmjs.org', 'registry.npmjs.org', 'pypi.org', 'files.pythonhosted.org',
    'astral.sh', 'pkg.go.dev', 'crates.io', 'modelcontextprotocol.io', 'smithery.ai',
    'context7.com', 'glama.ai'
  ];

  function normalizeHostInput(raw) {
    let s = (raw || '').trim().toLowerCase();
    const schemeIdx = s.indexOf('://');
    if (schemeIdx >= 0) s = s.slice(schemeIdx + 3);
    const cutIdx = s.search(/[/?#]/);
    if (cutIdx >= 0) s = s.slice(0, cutIdx);
    const atIdx = s.lastIndexOf('@');
    if (atIdx >= 0) s = s.slice(atIdx + 1);
    if (s.includes(':') && !s.startsWith('[')) {
      s = s.split(':')[0];
    }
    return s.replace(/^\*\./, '').replace(/^\.+|\.+$/g, '');
  }

  function matchRule(host, rule) {
    if (rule.startsWith('.')) {
      return host.endsWith(rule) || host === rule.slice(1);
    }
    return host === rule || host.endsWith('.' + rule);
  }

  function isPrivateIPLiteral(h) {
    if (h === 'localhost' || h === '::1' || h === '[::1]' || h === '0.0.0.0') return true;
    if (/^127\./.test(h) || /^10\./.test(h) || /^192\.168\./.test(h) || /^169\.254\./.test(h)) return true;
    const m172 = /^172\.(\d+)\./.exec(h);
    if (m172) {
      const sec = parseInt(m172[1], 10);
      if (sec >= 16 && sec <= 31) return true;
    }
    const m100 = /^100\.(\d+)\./.exec(h);
    if (m100) {
      const sec100 = parseInt(m100[1], 10);
      if (sec100 >= 64 && sec100 <= 127) return true;
    }
    const raw6 = h.replace(/^\[|\]$/g, '');
    return raw6.includes(':') && /^(fc|fd|fe80)/i.test(raw6);
  }

  function evaluateSmartPAC(rawInput) {
    const h = normalizeHostInput(rawInput);
    if (!h) {
      return { host: '—', action: 'direct', step: 1, pacReturn: 'DIRECT', reasonKey: 'pac_err_empty', rule: '' };
    }
    // Step 1: Private / Plain
    if (!h.includes('.') || isPrivateIPLiteral(h)) {
      return { host: h, action: 'direct', step: 1, pacReturn: 'DIRECT', reasonKey: 'pac_reason_private', rule: h };
    }
    // Step 2: BuiltinSelfBypassDomains
    for (const rule of SELF_BYPASS) {
      if (matchRule(h, rule)) {
        return { host: h, action: 'direct', step: 2, pacReturn: 'DIRECT', reasonKey: 'pac_reason_bypass', rule };
      }
    }
    // Step 3: TempOAuth / CustomDomains (empty in public default profile)
    // Step 4: Domestic ccTLDs + RUDirectDomains
    for (const suf of ['.ru', '.рф', '.xn--p1ai', '.su', '.by']) {
      if (h.endsWith(suf)) {
        return { host: h, action: 'direct', step: 4, pacReturn: 'DIRECT', reasonKey: 'pac_reason_tld', rule: `*${suf}` };
      }
    }
    for (const rule of RU_DIRECT) {
      if (matchRule(h, rule)) {
        return { host: h, action: 'direct', step: 4, pacReturn: 'DIRECT', reasonKey: 'pac_reason_ru_direct', rule };
      }
    }
    // Step 5: AIAndIDEDomains
    for (const rule of AI_AND_IDE) {
      if (matchRule(h, rule)) {
        return { host: h, action: 'proxy', step: 5, pacReturn: PAC_PROXY_CHAIN, reasonKey: 'pac_reason_ai', rule };
      }
    }
    // Step 6: Default fallthrough
    return { host: h, action: 'direct', step: 6, pacReturn: 'DIRECT', reasonKey: 'pac_reason_default', rule: '' };
  }

  const pacInput = document.getElementById('pac-input');
  const pacCheckBtn = document.getElementById('pac-check-btn');
  const pacResult = document.getElementById('pac-result');
  const pacFlowVerdict = document.getElementById('pac-flow-verdict');
  const pacReturnStr = document.getElementById('pac-return-str');
  const pacTraceItems = Array.from(document.querySelectorAll('#pac-trace li'));
  const pacReason = document.getElementById('pac-reason');
  const presetChips = Array.from(document.querySelectorAll('.preset-chip'));

  let pacBurstTimer = 0;
  let pacDebounceTimer = 0;
  let pacScanTimers = [];

  function clearPacAnimations() {
    window.clearTimeout(pacBurstTimer);
    for (const id of pacScanTimers) window.clearTimeout(id);
    pacScanTimers = [];
    for (const item of pacTraceItems) item.removeAttribute('data-scanning');
  }

  function runPacCheck(overrideHost, animate = false) {
    if (!pacInput || !pacResult) return;
    if (typeof overrideHost === 'string') {
      pacInput.value = overrideHost;
    }
    clearPacAnimations();

    const res = evaluateSmartPAC(pacInput.value);
    pacResult.dataset.route = res.action;
    const verdictLabel = res.action === 'proxy' ? t('pac_verdict_proxy') : t('pac_verdict_direct');
    if (animate) scrambleText(pacFlowVerdict, verdictLabel, 180);
    else pacFlowVerdict.textContent = verdictLabel;
    if (pacReturnStr) {
      pacReturnStr.textContent = `"${res.pacReturn}"`;
    }
    for (const item of pacTraceItems) {
      const matched = Number(item.dataset.step) === res.step;
      if (matched) {
        item.setAttribute('data-matched', 'true');
      } else {
        item.removeAttribute('data-matched');
      }
    }
    pacReason.textContent = t(res.reasonKey).replace('{rule}', res.rule);

    for (const chip of presetChips) {
      chip.setAttribute('aria-pressed', String(chip.dataset.host === res.host));
    }

    if (animate && !reducedMotionMQ.matches) {
      pacResult.removeAttribute('data-burst');
      void pacResult.offsetWidth;
      pacResult.setAttribute('data-burst', 'true');
      pacBurstTimer = window.setTimeout(() => {
        pacResult.removeAttribute('data-burst');
      }, 720);

      for (let step = 1; step < res.step; step++) {
        const el = pacTraceItems.find((item) => Number(item.dataset.step) === step);
        if (!el) continue;
        const startId = window.setTimeout(() => el.setAttribute('data-scanning', 'true'), (step - 1) * 34);
        const endId = window.setTimeout(() => el.removeAttribute('data-scanning'), step * 34 + 36);
        pacScanTimers.push(startId, endId);
      }
    }
  }

  if (pacCheckBtn) {
    pacCheckBtn.addEventListener('click', () => {
      window.clearTimeout(pacDebounceTimer);
      runPacCheck(undefined, true);
    });
  }
  if (pacInput) {
    pacInput.addEventListener('input', () => {
      window.clearTimeout(pacDebounceTimer);
      pacDebounceTimer = window.setTimeout(() => {
        runPacCheck(undefined, true);
      }, 140);
    });
    pacInput.addEventListener('keydown', (e) => {
      if (e.key === 'Enter') {
        e.preventDefault();
        window.clearTimeout(pacDebounceTimer);
        runPacCheck(undefined, true);
      }
    });
  }
  for (const chip of presetChips) {
    chip.addEventListener('click', () => {
      window.clearTimeout(pacDebounceTimer);
      runPacCheck(chip.dataset.host, true);
    });
  }

  // ---- Accessible Tablists + Animated Vertical Rail + OS Copyable Shimmer ----
  const tabControllers = new Map();
  const shimmerTimers = new WeakMap();

  function syncTabRail(tablist, activeTab) {
    if (!tablist || !activeTab) return;
    const rail = tablist.querySelector('.tab-rail-indicator');
    if (!rail) return;
    rail.style.transform = `translateY(${activeTab.offsetTop}px) scaleY(${activeTab.offsetHeight})`;
  }

  function triggerCopyableShimmer(panel) {
    if (!panel || reducedMotionMQ.matches) return;
    const blocks = Array.from(panel.querySelectorAll('.terminal-plate .copyable'));
    blocks.forEach((block, idx) => {
      window.clearTimeout(shimmerTimers.get(block));
      block.removeAttribute('data-shimmer');
      void block.offsetWidth;
      const startTimer = window.setTimeout(() => {
        block.setAttribute('data-shimmer', 'true');
        const endTimer = window.setTimeout(() => {
          block.removeAttribute('data-shimmer');
        }, 520);
        shimmerTimers.set(block, endTimer);
      }, idx * 65);
      shimmerTimers.set(block, startTimer);
    });
  }

  for (const shell of document.querySelectorAll('.tabs-shell')) {
    const tablist = shell.querySelector('[role="tablist"]');
    const tabs = Array.from(shell.querySelectorAll('[role="tab"]'));
    const panels = Array.from(shell.querySelectorAll('[role="tabpanel"]'));

    function activateTab(targetTab, focusIt, withEffect = true) {
      const targetId = targetTab.id;
      for (const tab of tabs) {
        const selected = tab === targetTab;
        tab.setAttribute('aria-selected', String(selected));
        tab.toggleAttribute('focusgroupstart', selected);
      }
      let activePanel = null;
      for (const panel of panels) {
        const active = panel.getAttribute('aria-labelledby') === targetId;
        if (active) {
          panel.removeAttribute('hidden');
          panel.setAttribute('tabindex', '0');
          activePanel = panel;
        } else {
          panel.setAttribute('hidden', 'until-found');
          panel.removeAttribute('tabindex');
        }
      }
      syncTabRail(tablist, targetTab);
      if (withEffect && shell.dataset.tabsGroup === 'install-os' && activePanel) {
        triggerCopyableShimmer(activePanel);
      }
      if (focusIt) {
        targetTab.focus({ preventScroll: true });
      }
    }

    for (const tab of tabs) {
      tab.addEventListener('click', () => activateTab(tab, false, true));
    }

    if (tablist) {
      tablist.addEventListener('keydown', (e) => {
        const idx = tabs.indexOf(document.activeElement);
        if (idx === -1) return;
        let nextIdx = -1;
        if (e.key === 'ArrowRight' || e.key === 'ArrowDown') nextIdx = (idx + 1) % tabs.length;
        else if (e.key === 'ArrowLeft' || e.key === 'ArrowUp') nextIdx = (idx - 1 + tabs.length) % tabs.length;
        else if (e.key === 'Home') nextIdx = 0;
        else if (e.key === 'End') nextIdx = tabs.length - 1;
        if (nextIdx >= 0) {
          e.preventDefault();
          activateTab(tabs[nextIdx], true, true);
        }
      });
    }

    for (const panel of panels) {
      panel.addEventListener('beforematch', () => {
        const tab = tabs.find((tb) => tb.id === panel.getAttribute('aria-labelledby'));
        if (tab) activateTab(tab, false, false);
      });
    }

    const initialTab = tabs.find((tb) => tb.getAttribute('aria-selected') === 'true') || tabs[0];
    if (initialTab) syncTabRail(tablist, initialTab);

    if (shell.dataset.tabsGroup) {
      tabControllers.set(shell.dataset.tabsGroup, {
        tabs,
        tablist,
        activateTab,
        syncRail: () => {
          const cur = tabs.find((tb) => tb.getAttribute('aria-selected') === 'true') || tabs[0];
          syncTabRail(tablist, cur);
        },
      });
    }
  }

  window.addEventListener('resize', () => {
    for (const ctrl of tabControllers.values()) ctrl.syncRail();
  }, { passive: true });

  const unixBtn = document.getElementById('hero-unix-btn');
  if (unixBtn) {
    unixBtn.addEventListener('click', () => {
      const ctrl = tabControllers.get('install-os');
      const unixTab = document.getElementById('tab-os-unix');
      if (ctrl && unixTab) ctrl.activateTab(unixTab, false, true);
    });
  }

  // ---- Native Win32 Lightbox (<dialog id="ui-lightbox">) ----
  const lightboxDialog = document.getElementById('ui-lightbox');
  const lightboxImg = document.getElementById('lightbox-img');
  const lightboxTitle = document.getElementById('lightbox-title');
  const lightboxCaption = document.getElementById('lightbox-caption');
  const lightboxCloseBtn = document.getElementById('lightbox-close');
  let lightboxReturnFocus = null;

  function openLightbox(triggerBtn) {
    if (!lightboxDialog || !triggerBtn) return;
    const src = triggerBtn.dataset.zoomSrc || './ui.png';
    const titleKey = triggerBtn.dataset.zoomTitle || 'tab_ui_dark';
    const capKey = triggerBtn.dataset.zoomCap || 'cap_ui_dark';
    const plateImg = triggerBtn.parentElement ? triggerBtn.parentElement.querySelector('img') : null;

    lightboxReturnFocus = document.activeElement && document.activeElement !== document.body
      ? document.activeElement
      : triggerBtn;
    if (lightboxImg) {
      lightboxImg.src = src;
      lightboxImg.alt = plateImg ? plateImg.alt : t(titleKey);
    }
    if (lightboxTitle) lightboxTitle.textContent = t(titleKey);
    if (lightboxCaption) lightboxCaption.innerHTML = t(capKey);
    if (!lightboxDialog.open) {
      lightboxDialog.showModal();
    }
  }

  for (const zoomBtn of document.querySelectorAll('.plate-zoom-btn')) {
    zoomBtn.addEventListener('click', () => openLightbox(zoomBtn));
  }
  for (const plateImg of document.querySelectorAll('.plate-canvas img')) {
    plateImg.addEventListener('click', () => {
      const zoomBtn = plateImg.parentElement ? plateImg.parentElement.querySelector('.plate-zoom-btn') : null;
      if (zoomBtn) openLightbox(zoomBtn);
    });
  }
  if (lightboxCloseBtn && lightboxDialog) {
    lightboxCloseBtn.addEventListener('click', () => lightboxDialog.close());
  }
  if (lightboxDialog) {
    lightboxDialog.addEventListener('click', (e) => {
      if (e.target === lightboxDialog) lightboxDialog.close();
    });
    lightboxDialog.addEventListener('close', () => {
      if (lightboxReturnFocus && typeof lightboxReturnFocus.focus === 'function') {
        lightboxReturnFocus.focus({ preventScroll: true });
      }
      lightboxReturnFocus = null;
    });
  }

  // ---- Copy Buttons (Invoker --copy + fallback + role="status") ----
  const copyTimers = new WeakMap();
  let lastAnnouncement = '';

  function reportCopy(button, ok) {
    const tip = button.nextElementSibling;
    if (!tip) return;
    window.clearTimeout(copyTimers.get(button));
    button.removeAttribute('data-copied');
    button.removeAttribute('data-failed');

    let message = ok ? t('copied') : t('copy_failed');
    if (message === lastAnnouncement) message += '\u00A0';
    lastAnnouncement = message;

    tip.textContent = '';
    void button.offsetWidth;
    button.setAttribute(ok ? 'data-copied' : 'data-failed', '');
    window.requestAnimationFrame(() => {
      tip.textContent = message;
    });

    copyTimers.set(button, window.setTimeout(() => {
      button.removeAttribute('data-copied');
      button.removeAttribute('data-failed');
      tip.textContent = '';
    }, 2000));
  }

  function legacyCopy(text) {
    const previousFocus = document.activeElement;
    const field = Object.assign(document.createElement('textarea'), { value: text });
    field.setAttribute('readonly', '');
    field.style.cssText = 'position:fixed;inset-block-start:0;opacity:0';
    document.body.append(field);
    field.select();
    try {
      return document.execCommand('copy');
    } finally {
      field.remove();
      if (previousFocus && typeof previousFocus.focus === 'function') {
        previousFocus.focus({ preventScroll: true });
      }
    }
  }

  async function performCopy(button, target) {
    const text = target.matches('input, textarea') ? target.value : target.innerText.trim();
    if (!text) return;
    try {
      await navigator.clipboard.writeText(text);
      reportCopy(button, true);
    } catch {
      reportCopy(button, legacyCopy(text));
    }
  }

  document.addEventListener('command', (event) => {
    if (event.command === '--copy' && event.target) {
      performCopy(event.source, event.target);
    }
  }, true);

  if (!('CommandEvent' in window)) {
    document.addEventListener('click', (event) => {
      if (event.defaultPrevented) return;
      const button = event.target.closest('button[command="--copy"]');
      if (!button) return;
      const target = document.getElementById(button.getAttribute('commandfor'));
      if (target) performCopy(button, target);
    });
  }

  // ---- Bilingual RU / EN Language Switcher ----
  const langToggleBtn = document.getElementById('lang-toggle');
  const langLabel = document.getElementById('lang-label');

  function applyLanguage(lang, persist) {
    currentLang = lang === 'en' ? 'en' : 'ru';
    document.documentElement.lang = currentLang;
    document.title = t('page_title');

    if (persist) {
      try {
        localStorage.setItem('pt-lang', currentLang);
      } catch (_) {}
    }

    for (const el of document.querySelectorAll('[data-i18n]')) {
      el.textContent = t(el.dataset.i18n);
    }
    for (const el of document.querySelectorAll('[data-i18n-html]')) {
      el.innerHTML = t(el.dataset.i18nHtml);
    }
    for (const el of document.querySelectorAll('[data-i18n-aria]')) {
      el.setAttribute('aria-label', t(el.dataset.i18nAria));
    }
    for (const el of document.querySelectorAll('[data-i18n-placeholder]')) {
      el.setAttribute('placeholder', t(el.dataset.i18nPlaceholder));
    }

    if (langLabel && langToggleBtn) {
      langLabel.textContent = currentLang === 'ru' ? 'EN' : 'RU';
      langToggleBtn.setAttribute(
        'aria-label',
        currentLang === 'ru' ? 'Switch language to English' : 'Переключить язык на русский'
      );
    }

    updatePrismUI(false);
    updatePwpVizUI(false);
    renderPwpVizFrame(pwpVizState.lastTime);
    runPacCheck();
    syncNavIndicator();
    for (const ctrl of tabControllers.values()) ctrl.syncRail();
    if (cmdDialog && cmdDialog.open) renderCmdkResults();

    const formatted = formatSize(releaseSizeRaw, currentLang);
    const heroSize = document.getElementById('hero-win-size');
    const specSize = document.getElementById('spec-bin-size');
    if (heroSize) heroSize.textContent = formatted;
    if (specSize) specSize.textContent = formatted;
  }

  if (langToggleBtn) {
    langToggleBtn.addEventListener('click', () => {
      applyLanguage(currentLang === 'ru' ? 'en' : 'ru', true);
    });
  }

  // ---- Silent Live GitHub Release Enrichment (Zero-CLS) ----
  async function enrichLatestRelease() {
    if (!window.fetch || window.location.protocol === 'file:') return;
    const ctrl = new AbortController();
    const timer = window.setTimeout(() => ctrl.abort(), 3500);
    try {
      const resp = await fetch('https://api.github.com/repos/keenfolk1-lgtm/antigravity-unlocker/releases/latest', {
        headers: { Accept: 'application/vnd.github+json' },
        signal: ctrl.signal,
      });
      if (!resp.ok) return;
      const data = await resp.json();
      if (!data || !data.tag_name) return;

      const navVersion = document.getElementById('nav-version');
      if (navVersion) navVersion.textContent = data.tag_name;

      const exeAsset = Array.isArray(data.assets)
        ? data.assets.find((a) => a && a.name === 'PixelTunnel_v4.exe')
        : null;

      if (exeAsset) {
        const dlBtn = document.getElementById('hero-download-btn');
        if (dlBtn && exeAsset.browser_download_url) {
          dlBtn.href = exeAsset.browser_download_url;
        }
        if (typeof exeAsset.size === 'number' && exeAsset.size > 0) {
          releaseSizeRaw = (exeAsset.size / (1024 * 1024)).toFixed(1);
          const formatted = formatSize(releaseSizeRaw, currentLang);
          const heroSize = document.getElementById('hero-win-size');
          const specSize = document.getElementById('spec-bin-size');
          if (heroSize) heroSize.textContent = formatted;
          if (specSize) specSize.textContent = formatted;
        }
        if (typeof exeAsset.digest === 'string' && exeAsset.digest.startsWith('sha256:')) {
          const shaEl = document.getElementById('sha-expected-value');
          const shaLbl = document.getElementById('sha-release-label');
          if (shaEl) shaEl.textContent = exeAsset.digest.slice(7);
          if (shaLbl) shaLbl.textContent = `SHA-256 (${data.tag_name})`;
        }
      }
    } catch (_) {
      // Offline / rate-limited fallback silently keeps static v4.2.6 values
    } finally {
      window.clearTimeout(timer);
    }
  }

  // ---- Scroll-Spy Active Nav Indicator + Interruptible rAF Glide ----
  const siteHeader = document.querySelector('.site-header');
  const mainNav = document.querySelector('.main-nav');
  const navIndicator = document.getElementById('nav-indicator');
  const navLinks = Array.from(document.querySelectorAll('.main-nav a, .mobile-nav-track a'));
  const spySections = ['features', 'routing', 'interface', 'install', 'faq']
    .map((id) => document.getElementById(id))
    .filter(Boolean);
  let activeSectionId = '';
  let glideRafId = 0;
  let glideLockId = '';
  let arriveTimer = 0;
  const visibleIds = new Set();

  function syncNavIndicator() {
    if (!mainNav || !navIndicator) return;
    const activeDesktopLink = activeSectionId
      ? mainNav.querySelector(`a[href="#${activeSectionId}"]`)
      : null;
    if (!activeDesktopLink || mainNav.offsetParent === null) {
      navIndicator.classList.remove('is-visible');
      return;
    }
    navIndicator.style.width = `${activeDesktopLink.offsetWidth}px`;
    navIndicator.style.transform = `translateX(${activeDesktopLink.offsetLeft}px)`;
    navIndicator.classList.add('is-visible');
  }

  function setActiveSection(id) {
    activeSectionId = id || '';
    for (const link of navLinks) {
      const match = link.getAttribute('href') === `#${activeSectionId}`;
      if (match) {
        link.setAttribute('aria-current', 'location');
      } else {
        link.removeAttribute('aria-current');
      }
    }
    syncNavIndicator();
  }

  function syncSpyFromVisible() {
    const firstVisible = spySections.find((sec) => visibleIds.has(sec.id));
    if (firstVisible) {
      setActiveSection(firstVisible.id);
    } else if (window.scrollY < 160) {
      setActiveSection('');
    }
  }

  function markSectionArrived(el) {
    if (!el || reducedMotionMQ.matches) return;
    window.clearTimeout(arriveTimer);
    for (const sec of spySections) sec.removeAttribute('data-arrived');
    void el.offsetWidth;
    el.setAttribute('data-arrived', 'true');
    arriveTimer = window.setTimeout(() => {
      el.removeAttribute('data-arrived');
    }, 760);
  }

  function cancelGlide(unlockSpy = true) {
    if (glideRafId) {
      window.cancelAnimationFrame(glideRafId);
      glideRafId = 0;
    }
    if (unlockSpy && glideLockId) {
      glideLockId = '';
      syncSpyFromVisible();
    }
  }

  function glideToHash(hash, pushHistory = true) {
    if (!hash || !hash.startsWith('#')) return;
    const id = hash.slice(1);
    const target = id === 'top' ? null : document.getElementById(id);
    if (id !== 'top' && !target) return;

    cancelGlide(false);

    const headerH = siteHeader ? siteHeader.getBoundingClientRect().height : 56;
    const maxScroll = Math.max(0, document.documentElement.scrollHeight - window.innerHeight);
    let targetY = 0;
    if (target) {
      const rawTop = target.getBoundingClientRect().top + window.scrollY - (headerH + 16);
      targetY = Math.max(0, Math.min(maxScroll, Math.round(rawTop)));
    }

    if (spySections.some((sec) => sec.id === id)) {
      glideLockId = id;
      setActiveSection(id);
    } else if (id === 'top') {
      glideLockId = 'top';
      setActiveSection('');
    }

    if (pushHistory && window.location.hash !== hash) {
      try {
        history.pushState(null, '', hash);
      } catch (_) {}
    }

    const startY = window.scrollY;
    const delta = targetY - startY;

    if (reducedMotionMQ.matches || Math.abs(delta) < 2) {
      window.scrollTo(0, targetY);
      glideLockId = '';
      if (target) markSectionArrived(target);
      return;
    }

    const duration = Math.round(Math.min(720, Math.max(420, 380 + Math.abs(delta) * 0.14)));
    const startMs = performance.now();

    function step(nowMs) {
      const tNorm = Math.min(1, (nowMs - startMs) / duration);
      const eased = 1 - Math.pow(1 - tNorm, 5);
      window.scrollTo(0, startY + delta * eased);
      if (tNorm < 1) {
        glideRafId = window.requestAnimationFrame(step);
      } else {
        glideRafId = 0;
        glideLockId = '';
        if (target) markSectionArrived(target);
      }
    }

    glideRafId = window.requestAnimationFrame(step);
  }

  for (const anchor of document.querySelectorAll('a[href^="#"]')) {
    const href = anchor.getAttribute('href');
    if (!href || href === '#') continue;
    anchor.addEventListener('click', (e) => {
      if (e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) return;
      const targetId = href.slice(1);
      if (targetId === 'top' || document.getElementById(targetId)) {
        e.preventDefault();
        glideToHash(href, true);
      }
    });
  }

  window.addEventListener('wheel', () => cancelGlide(true), { passive: true });
  window.addEventListener('touchstart', () => cancelGlide(true), { passive: true });
  window.addEventListener('keydown', (e) => {
    if (!glideRafId) return;
    if (['Escape', 'ArrowUp', 'ArrowDown', 'PageUp', 'PageDown', 'Home', 'End', ' '].includes(e.key)) {
      cancelGlide(true);
    }
  });

  if ('IntersectionObserver' in window && spySections.length) {
    const spyObserver = new IntersectionObserver(
      (entries) => {
        for (const entry of entries) {
          if (entry.isIntersecting) visibleIds.add(entry.target.id);
          else visibleIds.delete(entry.target.id);
        }
        if (!glideLockId) {
          syncSpyFromVisible();
        }
      },
      { rootMargin: '-22% 0px -58% 0px', threshold: 0.01 }
    );
    for (const sec of spySections) spyObserver.observe(sec);
    window.addEventListener('resize', syncNavIndicator, { passive: true });
  }

  // ---- Interactive Command Palette (<dialog id="cmd-palette">) ----
  const cmdDialog = document.getElementById('cmd-palette');
  const cmdTriggerBtn = document.getElementById('cmdk-trigger');
  const cmdInput = document.getElementById('cmdk-input');
  const cmdList = document.getElementById('cmdk-list');
  const cmdCloseBtn = document.getElementById('cmdk-close');
  const cmdShortcutHint = document.getElementById('cmdk-shortcut-hint');
  let cmdkReturnFocus = null;
  let cmdkRenderedItems = [];
  let cmdkActiveIdx = 0;

  if (cmdShortcutHint) {
    const isApple = /Mac|iPhone|iPad|iPod/i.test(navigator.platform || navigator.userAgent || '');
    cmdShortcutHint.textContent = isApple ? '⌘K' : 'Ctrl+K';
  }

  function looksLikeHostQuery(raw) {
    const s = (raw || '').trim().toLowerCase();
    if (!s || /\s/.test(s)) return false;
    const h = normalizeHostInput(s);
    if (!h) return false;
    return h.includes('.') || h === 'localhost' || isPrivateIPLiteral(h);
  }

  function fuzzyMatchScore(query, haystack) {
    const q = query.trim().toLowerCase();
    if (!q) return 1;
    const text = haystack.toLowerCase();
    const idx = text.indexOf(q);
    if (idx >= 0) return 100 - idx * 0.2;
    let qi = 0;
    let score = 0;
    for (let i = 0; i < text.length && qi < q.length; i++) {
      if (text[i] === q[qi]) {
        score += 2;
        qi++;
      }
    }
    return qi === q.length ? score : 0;
  }

  function buildCommandCatalog() {
    const items = [
      { id: 'sec-features', group: 'cmdk_group_sections', title: t('nav_features'), sub: '01 · PWP-5 / Hydra-16 / AG_LS_PROXY', badge: '#features', keywords: 'features pwp-5 hydra-16 zapret errors domains архитектура возможности', run: () => glideToHash('#features') },
      { id: 'sec-routing', group: 'cmdk_group_sections', title: t('nav_routing'), sub: '02 · Zero-DNS Smart PAC & Wintun TUN', badge: '#routing', keywords: 'routing pac smart tun wintun маршрутизация', run: () => glideToHash('#routing') },
      { id: 'sec-interface', group: 'cmdk_group_sections', title: t('nav_interface'), sub: '03 · Win32 GDI + ClearType', badge: '#interface', keywords: 'interface ui win32 gdi screenshots интерфейс', run: () => glideToHash('#interface') },
      { id: 'sec-install', group: 'cmdk_group_sections', title: t('nav_install'), sub: '04 · Windows / macOS / Linux / WSL2', badge: '#install', keywords: 'install cli sha256 build установка', run: () => glideToHash('#install') },
      { id: 'sec-faq', group: 'cmdk_group_sections', title: t('nav_faq'), sub: '05 · Keys, Zapret, SmartScreen', badge: '#faq', keywords: 'faq questions answers вопросы', run: () => glideToHash('#faq') },

      { id: 'tab-win', group: 'cmdk_group_tabs', title: 'Windows x64', sub: 'PixelTunnel_v4.exe + PowerShell SHA-256', badge: 'OS', keywords: 'windows exe powershell sha256', run: () => { const c = tabControllers.get('install-os'); const tb = document.getElementById('tab-os-win'); if (c && tb) c.activateTab(tb, false, true); glideToHash('#install'); } },
      { id: 'tab-unix', group: 'cmdk_group_tabs', title: 'macOS & Linux', sub: 'install.sh · Apple Silicon / Intel / x64 / ARM64', badge: 'OS', keywords: 'macos linux curl install.sh unix', run: () => { const c = tabControllers.get('install-os'); const tb = document.getElementById('tab-os-unix'); if (c && tb) c.activateTab(tb, false, true); glideToHash('#install'); } },
      { id: 'tab-wsl', group: 'cmdk_group_tabs', title: 'CLI & WSL2', sub: 'HTTP_PROXY / HTTPS_PROXY / ALL_PROXY', badge: 'OS', keywords: 'wsl wsl2 cli env proxy', run: () => { const c = tabControllers.get('install-os'); const tb = document.getElementById('tab-os-wsl'); if (c && tb) c.activateTab(tb, false, true); glideToHash('#install'); } },
      { id: 'tab-src', group: 'cmdk_group_tabs', title: t('tab_os_src'), sub: 'Pure Go 1.26+ (CGO_ENABLED=0)', badge: 'SRC', keywords: 'source build go test', run: () => { const c = tabControllers.get('install-os'); const tb = document.getElementById('tab-os-src'); if (c && tb) c.activateTab(tb, false, true); glideToHash('#install'); } },
      { id: 'tab-ui-dark', group: 'cmdk_group_tabs', title: t('tab_ui_dark'), sub: 'Win32 UI Showcase', badge: 'UI', keywords: 'dark carbon theme screenshot ui', run: () => { const c = tabControllers.get('ui-showcase'); const tb = document.getElementById('tab-ui-dark'); if (c && tb) c.activateTab(tb, false, false); glideToHash('#interface'); } },
      { id: 'tab-ui-light', group: 'cmdk_group_tabs', title: t('tab_ui_light'), sub: 'Win32 UI Showcase', badge: 'UI', keywords: 'light paper theme screenshot ui', run: () => { const c = tabControllers.get('ui-showcase'); const tb = document.getElementById('tab-ui-light'); if (c && tb) c.activateTab(tb, false, false); glideToHash('#interface'); } },
      { id: 'tab-ui-diag', group: 'cmdk_group_tabs', title: t('tab_ui_diag'), sub: 'X-Ray & AutoFix', badge: 'UI', keywords: 'diagnostics xray autofix screenshot', run: () => { const c = tabControllers.get('ui-showcase'); const tb = document.getElementById('tab-ui-diag'); if (c && tb) c.activateTab(tb, false, false); glideToHash('#interface'); } },

      { id: 'act-theme', group: 'cmdk_group_actions', title: t('cmdk_act_theme'), sub: getResolvedTheme().toUpperCase(), badge: 'THEME', keywords: 'theme dark light carbon paper тема', run: () => { if (themeBtn) themeBtn.click(); } },
      { id: 'act-lang', group: 'cmdk_group_actions', title: t('cmdk_act_lang'), sub: `Current: ${currentLang.toUpperCase()}`, badge: currentLang === 'ru' ? 'EN' : 'RU', keywords: 'language ru en english russian язык', run: () => applyLanguage(currentLang === 'ru' ? 'en' : 'ru', true) },
      { id: 'act-prism', group: 'cmdk_group_actions', title: t('cmdk_act_prism'), sub: 'src/internal/ui/prism.go', badge: prismState.paused ? 'PLAY' : 'PAUSE', keywords: 'prism pause play animation призма пауза', run: () => { if (prismPauseBtn) prismPauseBtn.click(); } },
      { id: 'act-dl', group: 'cmdk_group_actions', title: t('cmdk_act_dl'), sub: formatSize(releaseSizeRaw, currentLang), badge: '.EXE', keywords: 'download exe windows release скачать', run: () => { const a = document.getElementById('hero-download-btn'); if (a) window.open(a.href, '_blank', 'noopener,noreferrer'); } },
      { id: 'act-gh', group: 'cmdk_group_actions', title: t('cmdk_act_gh'), sub: 'keenfolk1-lgtm/antigravity-unlocker', badge: 'GITHUB', keywords: 'github repo source code', run: () => window.open('https://github.com/keenfolk1-lgtm/antigravity-unlocker', '_blank', 'noopener,noreferrer') },
      { id: 'act-chg', group: 'cmdk_group_actions', title: t('cmdk_act_changelog'), sub: 'CHANGELOG.md', badge: 'LOG', keywords: 'changelog release notes', run: () => window.open('https://github.com/keenfolk1-lgtm/antigravity-unlocker/blob/main/CHANGELOG.md', '_blank', 'noopener,noreferrer') },
    ];

    for (const chip of presetChips) {
      const host = chip.dataset.host;
      if (!host) continue;
      const res = evaluateSmartPAC(host);
      items.push({
        id: `preset-${host}`,
        group: 'cmdk_group_presets',
        title: host,
        sub: t('cmdk_pac_sub').replace('{step}', String(res.step)),
        badge: res.action === 'proxy' ? 'PROXY' : 'DIRECT',
        route: res.action,
        keywords: `pac domain ${host} ${res.action}`,
        run: () => {
          runPacCheck(host, true);
          glideToHash('#routing');
        },
      });
    }
    return items;
  }

  function updateCmdkActiveUI() {
    if (!cmdList || !cmdInput) return;
    const optionEls = Array.from(cmdList.querySelectorAll('.cmdk-item'));
    optionEls.forEach((el, idx) => {
      const active = idx === cmdkActiveIdx;
      el.classList.toggle('is-active', active);
      el.setAttribute('aria-selected', String(active));
      if (active) {
        cmdInput.setAttribute('aria-activedescendant', el.id);
        el.scrollIntoView({ block: 'nearest' });
      }
    });
    if (!optionEls.length) {
      cmdInput.removeAttribute('aria-activedescendant');
    }
  }

  function renderCmdkResults() {
    if (!cmdList || !cmdInput) return;
    const query = cmdInput.value || '';
    const catalog = buildCommandCatalog();
    const results = [];

    if (looksLikeHostQuery(query)) {
      const pacRes = evaluateSmartPAC(query);
      results.push({
        id: 'live-pac-eval',
        group: 'cmdk_group_pac',
        title: pacRes.host,
        sub: t(pacRes.reasonKey).replace('{rule}', pacRes.rule),
        badge: pacRes.action === 'proxy' ? 'PROXY · PWP-5' : 'DIRECT',
        route: pacRes.action,
        run: () => {
          runPacCheck(query.trim(), true);
          glideToHash('#routing');
        },
      });
    }

    const qTrim = query.trim();
    const matched = catalog
      .map((item) => ({
        item,
        score: qTrim ? fuzzyMatchScore(qTrim, `${item.title} ${item.sub} ${item.keywords || ''}`) : 1,
      }))
      .filter((entry) => entry.score > 0);

    if (qTrim) {
      matched.sort((a, b) => b.score - a.score);
    }

    for (const entry of matched) {
      if (!qTrim && entry.item.group === 'cmdk_group_presets') continue;
      results.push(entry.item);
    }

    cmdkRenderedItems = results;
    cmdkActiveIdx = 0;
    cmdList.innerHTML = '';

    if (!results.length) {
      const empty = document.createElement('div');
      empty.className = 'cmdk-empty';
      empty.textContent = t('cmdk_empty');
      cmdList.appendChild(empty);
      updateCmdkActiveUI();
      return;
    }

    let lastGroup = '';
    results.forEach((item, idx) => {
      if (item.group !== lastGroup) {
        lastGroup = item.group;
        const grp = document.createElement('div');
        grp.className = 'cmdk-group-label';
        grp.textContent = t(item.group);
        cmdList.appendChild(grp);
      }

      const btn = document.createElement('button');
      btn.type = 'button';
      btn.id = `cmdk-opt-${idx}`;
      btn.className = 'cmdk-item';
      btn.setAttribute('role', 'option');
      btn.setAttribute('aria-selected', String(idx === 0));

      const main = document.createElement('span');
      main.className = 'cmdk-item-main';
      const titleEl = document.createElement('span');
      titleEl.className = 'cmdk-item-title';
      titleEl.textContent = item.title;
      const subEl = document.createElement('span');
      subEl.className = 'cmdk-item-sub';
      subEl.textContent = item.sub;
      main.append(titleEl, subEl);

      const badge = document.createElement('span');
      badge.className = 'cmdk-badge';
      if (item.route) badge.dataset.route = item.route;
      badge.textContent = item.badge;

      btn.append(main, badge);
      btn.addEventListener('pointerenter', () => {
        cmdkActiveIdx = idx;
        updateCmdkActiveUI();
      });
      btn.addEventListener('click', () => {
        cmdDialog.close();
        item.run();
      });

      cmdList.appendChild(btn);
    });

    updateCmdkActiveUI();
  }

  function openCmdPalette() {
    if (!cmdDialog) return;
    if (lightboxDialog && lightboxDialog.open) lightboxDialog.close();
    cmdkReturnFocus = document.activeElement;
    if (cmdInput) cmdInput.value = '';
    renderCmdkResults();
    if (!cmdDialog.open) {
      cmdDialog.showModal();
    }
    if (cmdInput) cmdInput.focus();
  }

  if (cmdTriggerBtn) {
    cmdTriggerBtn.addEventListener('click', openCmdPalette);
  }
  if (cmdCloseBtn && cmdDialog) {
    cmdCloseBtn.addEventListener('click', () => cmdDialog.close());
  }
  if (cmdInput) {
    cmdInput.addEventListener('input', renderCmdkResults);
    cmdInput.addEventListener('keydown', (e) => {
      if (!cmdkRenderedItems.length) return;
      if (e.key === 'ArrowDown') {
        e.preventDefault();
        cmdkActiveIdx = (cmdkActiveIdx + 1) % cmdkRenderedItems.length;
        updateCmdkActiveUI();
      } else if (e.key === 'ArrowUp') {
        e.preventDefault();
        cmdkActiveIdx = (cmdkActiveIdx - 1 + cmdkRenderedItems.length) % cmdkRenderedItems.length;
        updateCmdkActiveUI();
      } else if (e.key === 'Enter') {
        e.preventDefault();
        const chosen = cmdkRenderedItems[cmdkActiveIdx];
        if (chosen) {
          cmdDialog.close();
          chosen.run();
        }
      }
    });
  }
  if (cmdDialog) {
    cmdDialog.addEventListener('click', (e) => {
      if (e.target === cmdDialog) cmdDialog.close();
    });
    cmdDialog.addEventListener('close', () => {
      if (cmdkReturnFocus && typeof cmdkReturnFocus.focus === 'function') {
        cmdkReturnFocus.focus({ preventScroll: true });
      }
      cmdkReturnFocus = null;
    });
  }

  document.addEventListener('keydown', (e) => {
    const key = (e.key || '').toLowerCase();
    if ((e.metaKey || e.ctrlKey) && key === 'k') {
      e.preventDefault();
      if (cmdDialog && cmdDialog.open) cmdDialog.close();
      else openCmdPalette();
      return;
    }
    if (key === '/' && !e.metaKey && !e.ctrlKey && !e.altKey) {
      const activeTag = document.activeElement ? document.activeElement.tagName : '';
      const isEditable = activeTag === 'INPUT' || activeTag === 'TEXTAREA' || activeTag === 'SELECT' || (document.activeElement && document.activeElement.isContentEditable);
      if (!isEditable && (!cmdDialog || !cmdDialog.open) && (!lightboxDialog || !lightboxDialog.open)) {
        e.preventDefault();
        openCmdPalette();
      }
    }
  });

  // ---- Init ----
  applyThemeFromStorage();
  applyLanguage(currentLang, false);
  ensurePrismLoop();
  ensurePwpVizLoop();
  enrichLatestRelease();
  if (document.fonts && document.fonts.ready) {
    document.fonts.ready.then(() => {
      syncNavIndicator();
      for (const ctrl of tabControllers.values()) ctrl.syncRail();
    }).catch(() => {});
  }
})();
