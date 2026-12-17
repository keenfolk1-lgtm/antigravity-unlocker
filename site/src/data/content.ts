export type Locale = 'ru' | 'en';
export type ThemeMode = 'dark' | 'light';
export type InstallTabId = 'win' | 'unix' | 'wsl' | 'src';
export type InterfaceTabId = 'dark' | 'light' | 'diag';
export type PrismMode = 'connected' | 'connecting' | 'idle';
export type PwpVizMode = 'phantom' | 'hydra';

export interface ReleaseInfo {
  version: string;
  sizeMbRaw: string;
  downloadUrl: string;
  sha256: string;
  manifestVersion: string;
}

export interface PacPresetChip {
  host: string;
  label: string;
}

export interface NavItem {
  id: 'features' | 'routing' | 'interface' | 'install' | 'faq';
  href: string;
  label: string;
}

export interface SpecMetric {
  id: 'binary' | 'cpu' | 'pac' | 'ptm3';
  value: string;
  label: string;
  note: string;
  monoValue?: boolean;
}

export interface ErrorEntry {
  code: string;
  context: string;
}

export interface TransportCard {
  id: 'ide' | 'wsl' | 'ptm3';
  title: string;
  body: string;
  meta: string;
}

export interface ModeComparison {
  id: 'pac' | 'tun';
  title: string;
  badge: string;
  isDefault?: boolean;
  description: string;
  specs: Array<{ label: string; value: string }>;
}

export interface InterfaceScreenshot {
  id: InterfaceTabId;
  src: string;
  width: number;
  height: number;
  tabTitle: string;
  tabMeta: string;
  alt: string;
  caption: string;
}

export interface ReleaseHighlight {
  id: string;
  title: string;
  body: string;
}

export interface FaqItem {
  id: string;
  question: string;
  answer: string;
  ctaLabel?: string;
  ctaHref?: string;
}

export interface SiteContent {
  meta: {
    title: string;
    description: string;
    ogTitle: string;
    ogDescription: string;
    localeCode: string;
  };
  a11y: {
    skipLink: string;
    navLabel: string;
    mobileNavLabel: string;
    brandHomeLabel: string;
    brandLogoAlt: string;
    openSearchLabel: string;
    switchLangLabel: string;
    switchToLightLabel: string;
    switchToDarkLabel: string;
    githubLinkLabel: string;
    copyShaLabel: string;
    copyCommandLabel: string;
    closeDialogLabel: string;
    zoomScreenshotLabel: string;
    pacPresetsLabel: string;
    pacTraceLabel: string;
    pwpTabsLabel: string;
    pwpCanvasLabel: string;
    prismBenchLabel: string;
    prismCanvasLabel: string;
    prismStatesLabel: string;
    prismPauseLabel: string;
    prismPlayLabel: string;
    interfaceTabsLabel: string;
    installTabsLabel: string;
    specStripLabel: string;
    cmdkResultsLabel: string;
  };
  header: {
    nav: NavItem[];
    searchLabel: string;
    langToggleText: string;
    githubLabel: string;
  };
  hero: {
    statusTag: string;
    title: string;
    lead: string;
    primaryCta: string;
    secondaryCta: string;
    trust: {
      freeLabel: string;
      openSourceLabel: string;
      shaPrefix: string;
      shaCopied: string;
      shaSumsLink: string;
      smartScreenLink: string;
    };
  };
  specs: SpecMetric[];
  bento: {
    sectionTitle: string;
    sectionLead: string;
    diagnosticsCard: {
      title: string;
      lead: string;
    };
    splitTunnelCard: {
      title: string;
      lead: string;
    };
    errorsCard: {
      title: string;
      lead: string;
      items: ErrorEntry[];
    };
    appsCard: {
      title: string;
      lead: string;
      note: string;
    };
  };
  transport: {
    sectionTitle: string;
    sectionLead: string;
    pwp: {
      title: string;
      description: string;
      tabPhantom: string;
      tabHydra: string;
      specPhantom: string;
      specHydra: string;
      boundaryLabel: string;
      exitLabel: string;
      bullets: string[];
    };
    prism: {
      title: string;
      subtitle: string;
      statusConnected: string;
      statusConnecting: string;
      statusIdle: string;
      stateConnected: string;
      stateConnecting: string;
      stateIdle: string;
      pause: string;
      play: string;
      hint: string;
    };
    cards: TransportCard[];
  };
  routing: {
    sectionTitle: string;
    sectionLead: string;
    inputLabel: string;
    inputPlaceholder: string;
    evaluateBtn: string;
    verdictProxy: string;
    verdictDirect: string;
    zeroDnsNote: string;
    traceSteps: {
      step1: string;
      step2: string;
      step3: string;
      step4: string;
      step5: string;
      step6: string;
    };
    reasons: {
      empty: string;
      privateIp: string;
      selfBypass: string;
      ccTld: string;
      ruDirect: string;
      aiAndIde: string;
      defaultDirect: string;
    };
    modes: ModeComparison[];
  };
  interfaceShowcase: {
    sectionTitle: string;
    sectionLead: string;
    runtimeLabel: string;
    runtimeValue: string;
    depsLabel: string;
    depsValue: string;
    lightboxKicker: string;
    zoomActionText: string;
    screenshots: InterfaceScreenshot[];
  };
  install: {
    sectionTitle: string;
    sectionLead: string;
    tabs: Record<InstallTabId, string>;
    copied: string;
    copyFailed: string;
    win: {
      steps: [string, string, string];
      releasesLinkLabel: string;
      hashCommandLabel: string;
      expectedHashLabel: string;
      verifyCard: {
        title: string;
        body: string;
        actionSha: string;
        actionSource: string;
        actionBuild: string;
      };
    };
    unix: {
      description: string;
      installCmdLabel: string;
      cliCmdsLabel: string;
      cliBlock: string;
    };
    wsl: {
      description: string;
      psCmdLabel: string;
      securityNote: string;
    };
    src: {
      description: string;
      buildCmdLabel: string;
      testCmdLabel: string;
    };
  };
  release: {
    versionTagLabel: string;
    title: string;
    changelogCta: string;
    highlights: ReleaseHighlight[];
  };
  faq: {
    sectionTitle: string;
    sectionLead: string;
    items: FaqItem[];
  };
  finalCta: {
    title: string;
    lead: string;
    primaryCta: string;
    secondaryCta: string;
    shaLink: string;
    releasesLink: string;
  };
  footer: {
    tagline: string;
    links: {
      github: string;
      releases: string;
      telegram: string;
      pixelstore: string;
      donate: string;
    };
  };
  commandPalette: {
    dialogTitle: string;
    placeholder: string;
    empty: string;
    footNav: string;
    footPac: string;
    groups: {
      pac: string;
      sections: string;
      tabs: string;
      presets: string;
      actions: string;
    };
    pacSubTemplate: string;
    sectionSubs: Record<NavItem['id'], string>;
    actions: {
      toggleTheme: string;
      switchLang: string;
      togglePrism: string;
      downloadWin: string;
      openGithub: string;
      openChangelog: string;
    };
  };
}

export const RELEASE_CONFIG = {
  repoSlug: 'keenfolk1-lgtm/antigravity-unlocker',
  githubApiLatestUrl: 'https://api.github.com/repos/keenfolk1-lgtm/antigravity-unlocker/releases/latest',
  siteBaseUrl: 'https://keenfolk1-lgtm.github.io/antigravity-unlocker/',
  ogImageUrl: 'https://keenfolk1-lgtm.github.io/antigravity-unlocker/og-preview.png',
  assetName: 'PixelTunnel_v4.exe',
  fallback: {
    version: 'v4.4.0',
    sizeMbRaw: '13.2',
    downloadUrl: 'https://github.com/keenfolk1-lgtm/antigravity-unlocker/releases/latest/download/PixelTunnel_v4.exe',
    sha256: '1c31a6a34533b1ffb04aa14319cfee91d3f022ca55ea6d3f8d0c90463d32c062',
    manifestVersion: 'v179606033',
  } satisfies ReleaseInfo,
  links: {
    repo: 'https://github.com/keenfolk1-lgtm/antigravity-unlocker',
    releases: 'https://github.com/keenfolk1-lgtm/antigravity-unlocker/releases/latest',
    shaSums: 'https://github.com/keenfolk1-lgtm/antigravity-unlocker/releases/latest/download/SHA256SUMS.txt',
    changelog: 'https://github.com/keenfolk1-lgtm/antigravity-unlocker/blob/main/CHANGELOG.md',
    sourceDir: 'https://github.com/keenfolk1-lgtm/antigravity-unlocker/tree/main/src',
    telegram: 'https://t.me/+DLRXwh4-IphlOTFi',
    donate: 'https://t.me/tribute/app?startapp=dU4B',
    pixelstore: 'https://pixelstore.space/',
    installScript: 'https://raw.githubusercontent.com/keenfolk1-lgtm/antigravity-unlocker/main/install.sh',
  },
} as const;

export const CLI_COMMANDS = {
  winHash: 'Get-FileHash .\\PixelTunnel_v4.exe -Algorithm SHA256',
  unixInstall: 'curl -fsSL https://raw.githubusercontent.com/keenfolk1-lgtm/antigravity-unlocker/main/install.sh | sh',
  psProxyEnv: [
    '$env:HTTP_PROXY="http://127.0.0.1:17890"',
    '$env:HTTPS_PROXY="http://127.0.0.1:17890"',
    '$env:ALL_PROXY="socks5h://127.0.0.1:17891"',
  ].join('\n'),
  buildWin: 'powershell -ExecutionPolicy Bypass -File .\\build.ps1',
  goTest: 'cd src && PIXEL_TEST_LOCAL_SANDBOX=1 go test -v ./...',
} as const;

export const SUPPORTED_APPS: readonly string[] = [
  'Antigravity 2.0 / IDE',
  'Google AI Studio',
  'Gemini CLI',
  'Cursor',
  'Claude Code',
  'Codex CLI',
  'Windsurf',
  'ChatGPT & Claude',
  'GitHub Copilot',
  'Perplexity',
  'Telegram Desktop',
  'Spotify / X / Canva',
] as const;

export const PAC_CONFIG = {
  endpoint: 'http://127.0.0.1:17890/proxy.pac',
  proxyChain: 'PROXY 127.0.0.1:17890; SOCKS5 127.0.0.1:17891',
  defaultHost: 'antigravity.google',
  selfBypassDomains: ['localhost', 'localhost.localdomain', 'pixelstore.space'] as readonly string[],
  ruDirectSuffixes: ['.ru', '.рф', '.xn--p1ai', '.su', '.by'] as readonly string[],
  ruDirectDomains: [
    'gosuslugi.ru',
    'sberbank.ru',
    'online.sberbank.ru',
    'tbank.ru',
    'tinkoff.ru',
    'vtb.ru',
    'alfabank.ru',
    'yandex.ru',
    'ya.ru',
    'vk.com',
    'ozon.ru',
    'wildberries.ru',
    'avito.ru',
    'kinopoisk.ru',
    'rzd.ru',
    'nalog.gov.ru',
    'mos.ru',
  ] as readonly string[],
  aiAndIdeDomains: [
    // Google Antigravity
    'antigravity.google',
    'antigravity-unleash.goog',
    'antigravity-unlocker.pages.dev',
    'antigravity.dev',
    'daily-cloudcode-pa.googleapis.com',
    'cloudcode-pa.googleapis.com',
    'cloudaicompanion.googleapis.com',
    'daily-cloud-pa.clients6.google.com',
    'aicode.googleapis.com',

    // Google AI Studio, Gemini & Auth
    'accounts.youtube.com',
    'challenges.cloudflare.com',
    'auth.openai.com',
    'auth0.openai.com',
    'clerk.com',
    'workos.com',
    'aistudio.google.com',
    'ai.studio',
    'aistudio.google',
    'makersuite.google.com',
    'alkalimakersuite-pa.clients6.google.com',
    'alkalimakersuiteapplets.pa.clients6.google.com',
    'webchannel-alkalimakersuite-pa.clients6.google.com',
    'generativelanguage.googleapis.com',
    'gemini.google.com',
    'gemini.google',
    'geminiweb-pa.clients6.google.com',
    'notebooklm.google.com',
    'notebooklm.google',
    'colab.research.google.com',
    'colab.google',
    'labs.google',
    'deepmind.google',
    'ai.google',
    'ai.google.dev',
    'jules.google',
    'firebase.studio',
    'accounts.google.com',
    'oauth2.googleapis.com',
    'googleapis.com',
    'gstatic.com',
    'googleusercontent.com',
    'usercontent.goog',
    'run.app',
    'web.app',
    'firebaseapp.com',
    'appspot.com',
    'withgoogle.com',
    'google.dev',
    'apis.google.com',

    // Anthropic / Claude
    'anthropic.com',
    'claude.ai',
    'claude.com',

    // OpenAI / ChatGPT / Codex
    'openai.com',
    'chatgpt.com',
    'oaistatic.com',
    'oaiusercontent.com',
    'auth0.com',

    // Cursor / Windsurf / Codeium
    'cursor.sh',
    'cursor.com',
    'api2.cursor.sh',
    'windsurf.com',
    'codeium.com',

    // MCP & Developer Package Registries
    'github.com',
    'api.github.com',
    'raw.githubusercontent.com',
    'githubusercontent.com',
    'ghcr.io',
    'npmjs.org',
    'registry.npmjs.org',
    'pypi.org',
    'files.pythonhosted.org',
    'astral.sh',
    'pkg.go.dev',
    'crates.io',
    'modelcontextprotocol.io',
    'smithery.ai',
    'context7.com',
    'glama.ai',
  ] as readonly string[],
  presetChips: [
    { host: 'antigravity.google', label: 'antigravity.google' },
    { host: 'accounts.youtube.com', label: 'accounts.youtube.com' },
    { host: 'generativelanguage.googleapis.com', label: 'googleapis.com' },
    { host: 'api.anthropic.com', label: 'api.anthropic.com' },
    { host: 'cursor.sh', label: 'cursor.sh' },
    { host: 'gosuslugi.ru', label: 'gosuslugi.ru' },
    { host: 'sberbank.ru', label: 'sberbank.ru' },
    { host: 'youtube.com', label: 'youtube.com' },
    { host: 'discord.com', label: 'discord.com' },
    { host: '192.168.1.1', label: '192.168.1.1' },
  ] satisfies readonly PacPresetChip[],
} as const;

/**
 * Single source of truth for formatting the binary size across Hero, Spec Strip,
 * Interface Showcase, Command Palette, and Final CTA.
 */
export function formatBinarySize(sizeMbRaw: string, locale: Locale): string {
  const clean = (sizeMbRaw || RELEASE_CONFIG.fallback.sizeMbRaw).trim();
  if (locale === 'en') {
    return `${clean.replace(',', '.')}\u00A0MB`;
  }
  return `${clean.replace('.', ',')}\u00A0МБ`;
}

export function formatShortSha(sha256: string, length = 12): string {
  const clean = (sha256 || RELEASE_CONFIG.fallback.sha256).trim();
  return clean.length > length ? `${clean.slice(0, length)}…` : clean;
}

export function interpolateTemplate(template: string, vars: Record<string, string>): string {
  return template.replace(/\{(\w+)\}/g, (match, key: string) =>
    Object.prototype.hasOwnProperty.call(vars, key) ? vars[key] : match
  );
}

export const CONTENT: Record<Locale, SiteContent> = {
  ru: {
    meta: {
      title: 'PixelTunnel — Open-Source прокси для Antigravity IDE, Cursor и AI-сервисов',
      description:
        'Бесплатный open-source split-tunnel прокси на чистом Go для Antigravity IDE, Cursor, Claude Code, Gemini CLI, AI Studio и Telegram. Один EXE для Windows и автономный CLI-сервис (HTTP/PAC :17890, SOCKS5h :17891) на macOS и Linux.',
      ogTitle: 'PixelTunnel — Open-Source прокси для Antigravity IDE и AI-инструментов',
      ogDescription:
        'Точечная маршрутизация Zero-DNS Smart PAC, адаптивный транспорт PWP-5 / Hydra-16 против 16 КБ блокировок и встроенный SOCKS5 для Telegram.',
      localeCode: 'ru_RU',
    },
    a11y: {
      skipLink: 'Перейти к основному содержимому',
      navLabel: 'Навигация по странице',
      mobileNavLabel: 'Быстрая навигация по разделам',
      brandHomeLabel: 'PixelTunnel — наверх страницы',
      brandLogoAlt: 'Логотип PixelTunnel',
      openSearchLabel: 'Открыть палитру команд и проверку Smart PAC (Ctrl+K)',
      switchLangLabel: 'Switch language to English',
      switchToLightLabel: 'Переключить на светлую тему Warm Paper',
      switchToDarkLabel: 'Переключить на тёмную тему Carbon',
      githubLinkLabel: 'Открыть репозиторий PixelTunnel на GitHub',
      copyShaLabel: 'Скопировать SHA-256 контрольную сумму PixelTunnel_v4.exe',
      copyCommandLabel: 'Скопировать команду в буфер обмена',
      closeDialogLabel: 'Закрыть окно',
      zoomScreenshotLabel: 'Открыть скриншот в масштабе 1:1',
      pacPresetsLabel: 'Примеры доменов для проверки маршрута',
      pacTraceLabel: 'Порядок проверки правил FindProxyForURL',
      pwpTabsLabel: 'Переключатель режима визуализации PWP-5',
      pwpCanvasLabel: 'Схема передачи пакетов PWP-5 и Hydra-16 через границу 16 КБ',
      prismBenchLabel: 'Интерактивный стенд преломления ASCII-призмы PixelTunnel',
      prismCanvasLabel: 'ASCII-призма PixelTunnel в реальном времени',
      prismStatesLabel: 'Режим состояния туннеля в призме',
      prismPauseLabel: 'Поставить анимацию призмы на паузу',
      prismPlayLabel: 'Возобновить анимацию призмы',
      interfaceTabsLabel: 'Скриншоты нативного интерфейса Win32',
      installTabsLabel: 'Способы установки по операционной системе',
      specStripLabel: 'Ключевые технические параметры',
      cmdkResultsLabel: 'Результаты поиска команд и проверки PAC',
    },
    header: {
      nav: [
        { id: 'features', href: '#features', label: 'Возможности' },
        { id: 'routing', href: '#routing', label: 'Маршрутизация' },
        { id: 'interface', href: '#interface', label: 'Интерфейс' },
        { id: 'install', href: '#install', label: 'Установка' },
        { id: 'faq', href: '#faq', label: 'Вопросы' },
      ],
      searchLabel: 'Поиск',
      langToggleText: 'EN',
      githubLabel: 'GitHub',
    },
    hero: {
      statusTag: 'Open-source Go\u00A01.26 для\u00A0Windows, macOS и\u00A0Linux',
      title: 'Запустите Antigravity\u00A0IDE и\u00A0AI-инструменты без\u00A0региональных блокировок',
      lead: 'Точечный split-tunnel направляет в\u00A0туннель только AI-сервисы, IDE и\u00A0пакетные реестры, оставляя российские банки, Госуслуги и\u00A0локальную сеть напрямую. Один файл на\u00A0Windows размером {size}.',
      primaryCta: 'Скачать PixelTunnel_v4.exe',
      secondaryCta: 'macOS и Linux',
      trust: {
        freeLabel: 'Бесплатно и без ключа',
        openSourceLabel: 'Открытый код на Go',
        shaPrefix: 'SHA-256',
        shaCopied: 'Хэш скопирован',
        shaSumsLink: 'SHA256SUMS.txt',
        smartScreenLink: 'Предупреждение SmartScreen? Как проверить',
      },
    },
    specs: [
      {
        id: 'binary',
        value: '{size}',
        label: 'Нативный Win32 GDI',
        note: 'Чистый Go\u00A01.26 без\u00A0Node.js и\u00A0WebView2',
      },
      {
        id: 'cpu',
        value: '0%',
        label: 'Нагрузка CPU в\u00A0простое',
        note: 'Анимации ставят себя на\u00A0паузу в\u00A0свёрнутом окне',
      },
      {
        id: 'pac',
        value: ':17890 / :17891',
        label: 'Zero-DNS PAC и\u00A0SOCKS5',
        note: 'Локальная маршрутизация без\u00A0вызовов dnsResolve()',
        monoValue: true,
      },
      {
        id: 'ptm3',
        value: 'ECDSA P-256',
        label: 'Подписанный манифест PTM3',
        note: 'Защита от\u00A0отката и\u00A0обновление узлов каждые 5\u00A0мин',
        monoValue: true,
      },
    ],
    bento: {
      sectionTitle: 'Решает блокировки IDE и\u00A0сохраняет прямой доступ к\u00A0российским сервисам',
      sectionLead: 'Смотрите в\u00A0реальном времени, как диагностика X-Ray обходит зависание на\u00A016\u00A0КБ, а\u00A0Smart\u00A0PAC разделяет трафик.',
      diagnosticsCard: {
        title: 'Диагностика 3.0 и\u00A0AutoFix при\u00A0зависании 16\u00A0КБ',
        lead: 'Матрица X-Ray находит блокировку на\u00A0границе 16\u00A0КБ и\u00A0в\u00A0один клик переводит канал на\u00A0фрагментацию Hydra-16.',
      },
      splitTunnelCard: {
        title: 'Раздельная маршрутизация без\u00A0переключения VPN',
        lead: 'Сбербанк, Госуслуги и\u00A0LAN идут напрямую через провайдера, пока Antigravity и\u00A0Claude работают через PWP-5.',
      },
      errorsCard: {
        title: 'Устраняемые ошибки доступа',
        lead: 'Снимает региональные отказы и\u00A0обрывы OAuth2 при\u00A0входе и\u00A0работе в\u00A0IDE, браузере и\u00A0терминале:',
        items: [
          { code: 'Your current account is not eligible', context: 'Региональный отказ Antigravity IDE' },
          { code: 'User location is not supported for the API use', context: 'Ограничение Gemini API и AI Studio' },
          { code: 'HTTP 403', context: 'Блокировка API-запросов по IP' },
          { code: 'OAuth2 callback timeout', context: 'Зависание авторизации Google / OpenAI' },
          { code: '16KB TLS stall', context: 'Сброс потока ТСПУ после первых 16 КБ' },
        ],
      },
      appsCard: {
        title: '12\u00A0встроенных профилей сервисов и\u00A0IDE',
        lead: 'Домены для\u00A0авторизации, API и\u00A0пакетных реестров (npm, PyPI, ghcr.io) уже внесены в\u00A0правила Smart\u00A0PAC.',
        note: 'Любой дополнительный сайт добавляется во\u00A0вкладке «Свои домены» в\u00A0один клик.',
      },
    },
    transport: {
      sectionTitle: 'Адаптивный транспорт PWP-5 и\u00A0подхват открытой IDE',
      sectionLead: 'Двойной стек передачи данных обходит 16\u00A0КБ фильтрацию, синхронизирует окружение IDE и\u00A0обновляет список узлов на\u00A0лету.',
      pwp: {
        title: 'Phantom-TLS и\u00A0автопереход на\u00A0Hydra-16',
        description: 'По\u00A0умолчанию трафик идёт через Phantom-TLS с\u00A0отпечатком Chrome uTLS. При\u00A0зависании потока на\u00A0границе 16\u00A0КБ клиент переходит на\u00A0Hydra-16 с\u00A0нарезкой кадров по\u00A02400\u00A0байт и\u00A0возвращается после стабилизации маршрута.',
        tabPhantom: 'Phantom-TLS (Chrome uTLS)',
        tabHydra: 'Hydra-16 (обход 16 КБ)',
        specPhantom: 'uTLS / Chrome ClientHello',
        specHydra: 'Hydra-16 / чанки 2400 B',
        boundaryLabel: '16 КБ ТСПУ',
        exitLabel: 'УЗЕЛ PWP-5',
        bullets: [
          '2-probe Ping и сторож lastRx защищают канал от тихих зависаний',
          'Автодетект winws.exe (Zapret) и WinDivert включает режим No-Split',
          'Отдельные сессии изолируют запросы AI и Telegram от фоновых загрузок',
        ],
      },
      prism: {
        title: 'Стенд преломления пакетов',
        subtitle: 'Порт шейдера src/internal/ui/prism.go (45x13, 2x2 AA)',
        statusConnected: 'Подключён',
        statusConnecting: 'Поиск узла',
        statusIdle: 'Остановлен',
        stateConnected: 'Подключён',
        stateConnecting: 'Поиск узла',
        stateIdle: 'Остановлен',
        pause: 'Пауза',
        play: 'Запуск',
        hint: 'клик для импульса',
      },
      cards: [
        {
          id: 'ide',
          title: 'Подхват открытой IDE (AG_LS_PROXY)',
          body: 'На\u00A0Windows синхронизирует AG_LS_PROXY для\u00A0работающего процесса language_server в\u00A0Antigravity\u00A0IDE без\u00A0перезапуска и\u00A0чисто восстанавливает системный WinINet при\u00A0остановке.',
          meta: 'Antigravity 2.0 / WinINet',
        },
        {
          id: 'wsl',
          title: 'SOCKS5 для\u00A0Telegram и\u00A0мост WSL2',
          body: 'Локальный SOCKS5 на\u00A0127.0.0.1:17891 настраивает Telegram Desktop в\u00A0один клик. Мост WSL2 слушает только интерфейс vEthernet\u00A0(WSL) в\u00A0172.16.0.0/12 и\u00A0закрыт для\u00A0внешней сети.',
          meta: '127.0.0.1:17891 / vEthernet',
        },
        {
          id: 'ptm3',
          title: 'Подписанный манифест узлов PTM3',
          body: 'Файл nodes_v3.enc проверяется встроенным ключом ECDSA\u00A0P-256 с\u00A0защитой от\u00A0отката версии. Новые узлы подтягиваются каждые 5\u00A0минут без\u00A0разрыва активных сессий.',
          meta: 'ECDSA P-256 / 5 min reload',
        },
      ],
    },
    routing: {
      sectionTitle: 'Инспектор Zero-DNS Smart\u00A0PAC и\u00A0режимы работы',
      sectionLead: 'Введите любой домен или IP, чтобы увидеть точное решение по\u00A0правилам src/internal/pac/pac.go и\u00A0domains.go.',
      inputLabel: 'Домен или локальный IP для проверки',
      inputPlaceholder: 'Например, antigravity.google или gosuslugi.ru',
      evaluateBtn: 'Проверить',
      verdictProxy: 'PROXY (Туннель PWP-5)',
      verdictDirect: 'DIRECT (Напрямую)',
      zeroDnsNote: 'Функция FindProxyForURL обходится без\u00A0вызовов dnsResolve(), поэтому браузер и\u00A0система отвечают мгновенно даже на\u00A0локальных адресах.',
      traceSteps: {
        step1: 'Private / Plain host',
        step2: 'BuiltinSelfBypass',
        step3: 'Custom / Temp OAuth',
        step4: '.ru / .рф / .by + RUDirect',
        step5: 'AIAndIDEDomains',
        step6: 'Default fallthrough',
      },
      reasons: {
        empty: 'Введите доменное имя или локальный IP для проверки маршрута.',
        privateIp: 'Шаг 1 (Private / Plain): локальный или частный адрес ({rule}) всегда идёт напрямую (DIRECT).',
        selfBypass: 'Шаг 2 (BuiltinSelfBypassDomains): системное исключение ({rule}) защищено от зацикливания.',
        ccTld: 'Шаг 4 (ccTLD): национальная зона ({rule}) всегда открывается напрямую через провайдера.',
        ruDirect: 'Шаг 4 (RUDirectDomains): российский сервис ({rule}) работает напрямую без прокси.',
        aiAndIde: 'Шаг 5 (AIAndIDEDomains): совпадение с правилом {rule} — трафик направляется через шлюз PWP-5.',
        defaultDirect: 'Шаг 6 (Default DIRECT): домен вне списка AIAndIDEDomains остаётся DIRECT (при необходимости добавьте его в «Свои домены»).',
      },
      modes: [
        {
          id: 'pac',
          title: 'Точечный (Smart PAC)',
          badge: 'По умолчанию',
          isDefault: true,
          description: 'Проксирует AI-платформы, IDE, пакетные реестры (npm, PyPI, ghcr.io) и\u00A0ваши домены. Российские банки, .ru/.рф, YouTube и\u00A0Discord идут напрямую, а\u00A0Telegram использует локальный SOCKS5.',
          specs: [
            { label: 'HTTP PAC', value: ':17890' },
            { label: 'SOCKS5', value: ':17891' },
            { label: 'IDE Env', value: 'AG_LS_PROXY' },
          ],
        },
        {
          id: 'tun',
          title: 'Весь ПК (Wintun TUN)',
          badge: 'L3 Driver',
          description: 'Виртуальный адаптер Wintun для\u00A0CLI-утилит и\u00A0дочерних процессов Windows, игнорирующих системный PAC. Локальные подсети остаются в\u00A0обходе, а\u00A0при\u00A0сбое запускается 4-шаговое восстановление драйвера.',
          specs: [
            { label: 'Stack', value: 'IPv4 TCP / DNS' },
            { label: 'Scope', value: 'LAN Bypass' },
            { label: 'Recovery', value: '4-Step Self-Heal' },
          ],
        },
      ],
    },
    interfaceShowcase: {
      sectionTitle: 'Нативный Win32-интерфейс на\u00A0чистом Go',
      sectionLead: 'В\u00A0версии 4.2 клиент переписан с\u00A0Wails и\u00A0React на\u00A0Win32\u00A0GDI с\u00A0ClearType. Размер файла снизился с\u00A016,3\u00A0МБ до\u00A0{size}.',
      runtimeLabel: 'Движок UI',
      runtimeValue: 'Win32 GDI + ClearType',
      depsLabel: 'Node.js и WebView2',
      depsValue: '0 МБ',
      lightboxKicker: 'WIN32 GDI 1:1',
      zoomActionText: 'Открыть 1:1',
      screenshots: [
        {
          id: 'dark',
          src: './ui.png',
          width: 720,
          height: 492,
          tabTitle: 'Тёмная тема Carbon',
          tabMeta: '#0A0A0A',
          alt: 'Главное окно PixelTunnel v4.2 в тёмной теме Carbon на Windows',
          caption: 'Главное окно PixelTunnel в\u00A0тёмной теме Carbon (#0A0A0A): живая ASCII-призма, переключение PAC/TUN, выбор страны выхода и\u00A0быстрая настройка Telegram SOCKS5.',
        },
        {
          id: 'light',
          src: './ui-light.png',
          width: 720,
          height: 492,
          tabTitle: 'Светлая тема Warm Paper',
          tabMeta: '#F7F7F5',
          alt: 'Главное окно PixelTunnel v4.2 в светлой теме Warm Paper на Windows',
          caption: 'Светлая тема Warm Paper (#F7F7F5): чистые контрастные элементы управления, статус канала и\u00A0подключение Telegram в\u00A0один клик.',
        },
        {
          id: 'diag',
          src: './ui-diag.png',
          width: 720,
          height: 492,
          tabTitle: 'Диагностика 3.0',
          tabMeta: 'X-Ray & AutoFix',
          alt: 'Окно диагностики PixelTunnel v4.2 с проверкой Antigravity, Gemini API, Claude и кнопкой авторемонта',
          caption: 'Диагностика 3.0: параллельная проверка Antigravity, Gemini API, Claude и\u00A0Telegram, матрица X-Ray и\u00A0кнопка «Починить автоматически».',
        },
      ],
    },
    install: {
      sectionTitle: 'Установка, CLI и\u00A0проверка подлинности',
      sectionLead: 'Работает сразу после запуска с\u00A0бесплатными узлами. Прежние PRO-ключи и\u00A0свои домены из\u00A0v3.1.0 переносятся автоматически.',
      tabs: {
        win: 'Windows x64',
        unix: 'macOS и Linux',
        wsl: 'CLI и WSL2',
        src: 'Сборка из исходников',
      },
      copied: 'Скопировано',
      copyFailed: 'Не удалось скопировать',
      win: {
        steps: [
          'Скачайте PixelTunnel_v4.exe со\u00A0страницы GitHub Releases.',
          'Запустите файл и\u00A0нажмите «Запустить туннель». Лицензионный ключ не\u00A0требуется.',
          'Сверьте контрольную сумму файла в\u00A0PowerShell с\u00A0официальным хэшем релиза:',
        ],
        releasesLinkLabel: 'GitHub Releases',
        hashCommandLabel: 'Проверка SHA-256 в PowerShell',
        expectedHashLabel: 'Эталонный SHA-256 ({version})',
        verifyCard: {
          title: 'Почему Windows SmartScreen показывает предупреждение',
          body: 'Релизный бинарник собирается из\u00A0открытого кода на\u00A0Go без\u00A0платного EV-сертификата подписи, поэтому SmartScreen предупреждает о\u00A0новом .exe. Перед запуском вы\u00A0можете сверить SHA-256 с\u00A0файлом SHA256SUMS.txt, просмотреть исходники в\u00A0src/ или скомпилировать бинарник локально.',
          actionSha: 'Открыть SHA256SUMS.txt',
          actionSource: 'Проверить код в src/',
          actionBuild: 'Собрать самому',
        },
      },
      unix: {
        description: 'Скрипт определяет архитектуру (Apple Silicon, Intel, Linux x64 и\u00A0ARM64), скачивает бинарник, сверяет SHA256SUMS.txt и\u00A0регистрирует схему pixeltunnel://:',
        installCmdLabel: 'Установка одной командой',
        cliCmdsLabel: 'Основные команды CLI',
        cliBlock: [
          'pixeltunnel start            # запускает туннель, HTTP/PAC (:17890) и SOCKS5h (:17891)',
          'pixeltunnel status           # активный узел, транспорт и задержка',
          'pixeltunnel doctor           # проверка сети, ТСПУ и доступности AI API',
          'eval "$(pixeltunnel env)"    # переменные HTTP_PROXY, HTTPS_PROXY, ALL_PROXY и AG_LS_PROXY',
        ].join('\n'),
      },
      wsl: {
        description: 'Экспортируйте переменные прокси в\u00A0PowerShell для\u00A0Claude Code, Codex CLI или Gemini CLI, либо выполните eval "$(pixeltunnel env)" в\u00A0Linux, macOS и\u00A0WSL2:',
        psCmdLabel: 'Переменные окружения в PowerShell',
        securityNote: 'В\u00A0WSL2 локальный мост слушает только подсеть виртуального адаптера vEthernet\u00A0(WSL) (172.16.0.0/12) и\u00A0никогда не\u00A0открывает порт на\u00A00.0.0.0.',
      },
      src: {
        description: 'Для\u00A0сборки требуется только Go\u00A01.26+ (CGO_ENABLED=0). Компилятор C и\u00A0Node.js больше не\u00A0нужны:',
        buildCmdLabel: 'Сборка Windows EXE',
        testCmdLabel: 'Запуск офлайн-тестов Go',
      },
    },
    release: {
      versionTagLabel: 'Релиз',
      title: 'Что изменилось в\u00A0{version}',
      changelogCta: 'Открыть полный Changelog',
      highlights: [
        {
          id: 'cross-os-cli',
          title: 'Полноценный CLI для Linux/macOS и\u00A0кросс-сборки',
          body: 'Добавлены команды start, stop, status, doctor, env и\u00A0activate (HTTP/PAC :17890, SOCKS5h :17891), атомарный runtime.json (0600) и\u00A0проверка ELF/Mach-O при\u00A0обновлении на\u00A0Linux и\u00A0macOS (amd64/arm64).',
        },
        {
          id: 'google-terms-geo',
          title: 'Проверка реальной геолокации Google Terms в\u00A0диагностике',
          body: 'Ограниченная по\u00A0таймауту проба policies.google.com/terms выявляет блокировку региона выхода, отделяет WinINet-проверки от\u00A0Linux/macOS CLI и\u00A0предупреждает о\u00A0прямом обходе или\u00A0утечке IPv6 в\u00A0TUN.',
        },
        {
          id: 'fi-cluster-manifest',
          title: 'Узел по\u00A0умолчанию FI и\u00A0манифест v179606031',
          body: 'DefaultHost и\u00A0приоритет манифестов переведены на\u00A0FI (78.17.144.143), policies.google.com и\u00A0google.com включены в\u00A0AIAndIDEDomains, опубликован подписанный манифест v179606031.',
        },
      ],
    },
    faq: {
      sectionTitle: 'Частые вопросы',
      sectionLead: 'О\u00A0бесплатных серверах, совместимости с\u00A0Zapret, Windows SmartScreen и\u00A0проверке сборок.',
      items: [
        {
          id: 'keys',
          question: 'Нужен ли ключ или подписка для работы?',
          answer: 'Нет. Выдача новых платных ключей закрыта, а\u00A0бесплатные серверы работают без\u00A0ограничений по\u00A0времени сразу после запуска. Действующие PRO-ключи от\u00A0v3.1.0 переносятся автоматически или через команду pixeltunnel activate.',
        },
        {
          id: 'zapret',
          question: 'Конфликтует ли PixelTunnel с Zapret или GoodbyeDPI?',
          answer: 'Нет. В\u00A0режиме Smart\u00A0PAC домены YouTube и\u00A0Discord идут напрямую (DIRECT). При\u00A0старте клиент определяет наличие winws.exe или драйвера WinDivert и\u00A0переводит собственный TLS в\u00A0режим No-Split.',
        },
        {
          id: 'smartscreen',
          question: 'Почему Windows Defender или SmartScreen предупреждают при первом запуске?',
          answer: 'Исполняемый файл не\u00A0подписан коммерческим EV-сертификатом, поэтому SmartScreen показывает стандартное предупреждение для\u00A0неизвестного .exe. Сверьте хэш файла с\u00A0SHA256SUMS.txt в\u00A0релизе или соберите бинарник из\u00A0папки src/.',
        },
        {
          id: 'integrity',
          question: 'Как проверяется целостность серверов и открытого кода?',
          answer: 'Весь код клиента открыт в\u00A0репозитории в\u00A0папке src/, а\u00A0релизные бинарники собираются чистым Go. Манифест узлов nodes_v3.enc проверяется встроенным ключом по\u00A0подписи ECDSA\u00A0P-256 и\u00A0защите от\u00A0отката версии.',
        },
        {
          id: 'donate',
          question: 'Как поддержать бесплатные серверы проекта?',
          answer: 'Поставьте звёздочку репозиторию на\u00A0GitHub или помогите с\u00A0арендой зарубежных серверов на\u00A0странице поддержки.',
          ctaLabel: 'Поддержать серверы (ai.pixelstore.space/donate)',
          ctaHref: RELEASE_CONFIG.links.donate,
        },
      ],
    },
    finalCta: {
      title: 'Готово к\u00A0работе за\u00A0минуту',
      lead: 'Скачайте один файл для\u00A0Windows или поставьте CLI на\u00A0macOS и\u00A0Linux. Ключи и\u00A0регистрация не\u00A0требуются.',
      primaryCta: 'Скачать PixelTunnel_v4.exe',
      secondaryCta: 'Установить на macOS / Linux',
      shaLink: 'Проверить SHA256SUMS.txt',
      releasesLink: 'Все релизы на GitHub',
    },
    footer: {
      tagline: 'PixelTunnel — Open-Source Antigravity Unlocker',
      links: {
        github: 'GitHub',
        releases: 'Релизы',
        telegram: 'Telegram',
        pixelstore: 'pixelstore.space',
        donate: 'Поддержать серверы',
      },
    },
    commandPalette: {
      dialogTitle: 'Палитра команд и проверка Smart PAC',
      placeholder: 'Раздел, ОС, действие или домен для проверки Smart PAC…',
      empty: 'Ничего не найдено. Введите любой домен (например, discord.com) для проверки Smart PAC.',
      footNav: 'Стрелки выбор / Enter выполнить / Esc закрыть',
      footPac: 'Любой домен проверяется через Smart PAC',
      groups: {
        pac: 'Проверка Smart PAC',
        sections: 'Разделы страницы',
        tabs: 'Вкладки интерфейса и ОС',
        presets: 'Примеры доменов PAC',
        actions: 'Действия',
      },
      pacSubTemplate: 'Открыть в инспекторе Smart PAC (шаг {step})',
      sectionSubs: {
        features: 'Диагностика X-Ray, ошибки доступа, транспорт PWP-5',
        routing: 'Инспектор Zero-DNS Smart PAC и Wintun TUN',
        interface: 'Скриншоты нативного Win32 GDI в масштабе 1:1',
        install: 'Windows x64, macOS, Linux, WSL2 и проверка SHA-256',
        faq: 'Бесплатные узлы, Zapret, SmartScreen и исходный код',
      },
      actions: {
        toggleTheme: 'Переключить тему (Carbon / Warm Paper)',
        switchLang: 'Switch language to English (EN)',
        togglePrism: 'Пауза / запуск ASCII-призмы',
        downloadWin: 'Скачать PixelTunnel_v4.exe для Windows',
        openGithub: 'Открыть репозиторий на GitHub',
        openChangelog: 'Открыть Changelog релизов',
      },
    },
  },
  en: {
    meta: {
      title: 'PixelTunnel — Open-Source Split-Tunnel Proxy for Antigravity IDE & AI Tools',
      description:
        'Free open-source pure-Go split-tunnel proxy and region unlocker for Antigravity IDE, Cursor, Claude Code, Gemini CLI, AI Studio, and Telegram. Single Win32 EXE on Windows, standalone CLI daemon (HTTP/PAC :17890, SOCKS5h :17891) on macOS and Linux.',
      ogTitle: 'PixelTunnel — Open-Source Proxy for Antigravity IDE and AI Tools',
      ogDescription:
        'Zero-DNS Smart PAC split routing, adaptive PWP-5 / Hydra-16 transport against 16 KB DPI stalls, and built-in Telegram SOCKS5.',
      localeCode: 'en_US',
    },
    a11y: {
      skipLink: 'Skip to main content',
      navLabel: 'Page navigation',
      mobileNavLabel: 'Quick section navigation',
      brandHomeLabel: 'PixelTunnel — back to top',
      brandLogoAlt: 'PixelTunnel logo',
      openSearchLabel: 'Open command palette and Smart PAC checker (Ctrl+K)',
      switchLangLabel: 'Переключить язык на русский',
      switchToLightLabel: 'Switch to Warm Paper light theme',
      switchToDarkLabel: 'Switch to Carbon dark theme',
      githubLinkLabel: 'Open PixelTunnel repository on GitHub',
      copyShaLabel: 'Copy SHA-256 checksum for PixelTunnel_v4.exe',
      copyCommandLabel: 'Copy command to clipboard',
      closeDialogLabel: 'Close dialog',
      zoomScreenshotLabel: 'Inspect screenshot at 1:1 scale',
      pacPresetsLabel: 'Sample domains to test routing',
      pacTraceLabel: 'FindProxyForURL rule precedence trace',
      pwpTabsLabel: 'PWP-5 transport visualizer mode',
      pwpCanvasLabel: 'PWP-5 and Hydra-16 frame transmission across the 16 KB boundary',
      prismBenchLabel: 'Interactive PixelTunnel ASCII prism refraction bench',
      prismCanvasLabel: 'Live PixelTunnel ASCII prism visualizer',
      prismStatesLabel: 'Prism tunnel state selector',
      prismPauseLabel: 'Pause prism animation',
      prismPlayLabel: 'Resume prism animation',
      interfaceTabsLabel: 'Native Win32 UI screenshots',
      installTabsLabel: 'Installation methods by operating system',
      specStripLabel: 'Key engineering specifications',
      cmdkResultsLabel: 'Command palette and Smart PAC results',
    },
    header: {
      nav: [
        { id: 'features', href: '#features', label: 'Features' },
        { id: 'routing', href: '#routing', label: 'Routing' },
        { id: 'interface', href: '#interface', label: 'Interface' },
        { id: 'install', href: '#install', label: 'Install' },
        { id: 'faq', href: '#faq', label: 'FAQ' },
      ],
      searchLabel: 'Search',
      langToggleText: 'RU',
      githubLabel: 'GitHub',
    },
    hero: {
      statusTag: 'Open-source Go 1.26 for Windows, macOS, and Linux',
      title: 'Run Antigravity IDE and AI tools without region blocks',
      lead: 'Zero-DNS Smart PAC routes only AI platforms, IDEs, and developer registries through the tunnel while domestic banks and LAN stay direct. Single {size} Win32 binary on Windows.',
      primaryCta: 'Download PixelTunnel_v4.exe',
      secondaryCta: 'macOS & Linux',
      trust: {
        freeLabel: 'Free, no license key',
        openSourceLabel: 'Open-source Go',
        shaPrefix: 'SHA-256',
        shaCopied: 'Checksum copied',
        shaSumsLink: 'SHA256SUMS.txt',
        smartScreenLink: 'SmartScreen warning? How to verify',
      },
    },
    specs: [
      {
        id: 'binary',
        value: '{size}',
        label: 'Native Win32 GDI',
        note: 'Pure Go 1.26 without Node.js or WebView2',
      },
      {
        id: 'cpu',
        value: '0%',
        label: 'Idle CPU usage',
        note: 'Animations pause automatically when minimized',
      },
      {
        id: 'pac',
        value: ':17890 / :17891',
        label: 'Zero-DNS PAC & SOCKS5',
        note: 'Local routing rules with zero dnsResolve() calls',
        monoValue: true,
      },
      {
        id: 'ptm3',
        value: 'ECDSA P-256',
        label: 'Signed PTM3 manifest',
        note: 'Anti-rollback checks with 5-minute hot reload',
        monoValue: true,
      },
    ],
    bento: {
      sectionTitle: 'Clears IDE region locks while keeping local traffic direct',
      sectionLead: 'See Diagnostics 3.0 resolve a 16 KB TLS stall in real time alongside selective Smart PAC split tunneling.',
      diagnosticsCard: {
        title: 'Diagnostics 3.0 & AutoFix for 16 KB stalls',
        lead: 'The X-Ray matrix isolates 16 KB DPI throttling and switches the tunnel to Hydra-16 2400 B shards in one click.',
      },
      splitTunnelCard: {
        title: 'Selective split tunneling with zero VPN toggling',
        lead: 'Domestic banks and LAN traffic stay directly on your ISP while Antigravity and Claude API route via PWP-5.',
      },
      errorsCard: {
        title: 'Errors resolved out of the box',
        lead: 'Fixes regional rejections and OAuth2 login timeouts across IDEs, web apps, and terminal coding agents:',
        items: [
          { code: 'Your current account is not eligible', context: 'Antigravity IDE region restriction' },
          { code: 'User location is not supported for the API use', context: 'Gemini API and AI Studio block' },
          { code: 'HTTP 403', context: 'Regional API access denial' },
          { code: 'OAuth2 callback timeout', context: 'Stalled Google / OpenAI auth flow' },
          { code: '16KB TLS stall', context: 'DPI stream freeze after 16 KB' },
        ],
      },
      appsCard: {
        title: '12 built-in app and IDE profiles',
        lead: 'Auth endpoints, AI APIs, and package registries (npm, PyPI, ghcr.io) are pre-configured in Smart PAC.',
        note: 'Add any extra domain in one click from the Custom Domains tab.',
      },
    },
    transport: {
      sectionTitle: 'Adaptive PWP-5 transport and zero-restart IDE hook',
      sectionLead: 'A dual-mode transport bypasses 16 KB inspection, syncs running IDE processes, and hot-reloads signed node manifests.',
      pwp: {
        title: 'Phantom-TLS with Hydra-16 failover',
        description: 'Primary traffic uses Phantom-TLS with a Chrome uTLS fingerprint. When 16 KB throttling stalls a stream, the client switches to 2400 B Hydra-16 shards and promotes back once the route clears.',
        tabPhantom: 'Phantom-TLS (Chrome uTLS)',
        tabHydra: 'Hydra-16 (16 KB failover)',
        specPhantom: 'uTLS / Chrome ClientHello',
        specHydra: 'Hydra-16 / 2400 B shards',
        boundaryLabel: '16 KB DPI',
        exitLabel: 'PWP-5 EXIT',
        bullets: [
          '2-probe Ping and lastRx watchdog prevent silent tunnel stalls',
          'Auto-detects winws.exe (Zapret) and WinDivert to enable No-Split',
          'Dedicated sessions isolate AI and Telegram traffic from bulk downloads',
        ],
      },
      prism: {
        title: 'Packet refraction bench',
        subtitle: 'Live canvas port of src/internal/ui/prism.go (45x13, 2x2 AA)',
        statusConnected: 'Connected',
        statusConnecting: 'Probing',
        statusIdle: 'Idle',
        stateConnected: 'Connected',
        stateConnecting: 'Probing',
        stateIdle: 'Idle',
        pause: 'Pause',
        play: 'Play',
        hint: 'click to refract',
      },
      cards: [
        {
          id: 'ide',
          title: 'Zero-restart IDE hook (AG_LS_PROXY)',
          body: 'Syncs AG_LS_PROXY for running Antigravity language_server processes on Windows without restarting the editor, and restores WinINet cleanly on disconnect.',
          meta: 'Antigravity 2.0 / WinINet',
        },
        {
          id: 'wsl',
          title: 'Telegram SOCKS5 and isolated WSL2 bridge',
          body: 'Built-in SOCKS5 on 127.0.0.1:17891 configures Telegram Desktop in one click. The WSL2 bridge binds strictly to vEthernet (WSL) (172.16.0.0/12) and never exposes 0.0.0.0.',
          meta: '127.0.0.1:17891 / vEthernet',
        },
        {
          id: 'ptm3',
          title: 'Signed PTM3 node manifest',
          body: 'nodes_v3.enc is verified with an embedded ECDSA P-256 public key and anti-rollback version checks. New exit nodes hot-reload every 5 minutes without dropping active sessions.',
          meta: 'ECDSA P-256 / 5 min reload',
        },
      ],
    },
    routing: {
      sectionTitle: 'Zero-DNS Smart PAC Inspector and modes',
      sectionLead: 'Test any domain or local IP against the exact rule order from src/internal/pac/pac.go and domains.go.',
      inputLabel: 'Domain or local IP address to evaluate',
      inputPlaceholder: 'e.g. antigravity.google or gosuslugi.ru',
      evaluateBtn: 'Evaluate',
      verdictProxy: 'PROXY (PWP-5 Tunnel)',
      verdictDirect: 'DIRECT (ISP Bypass)',
      zeroDnsNote: 'FindProxyForURL avoids dnsResolve() completely, preventing browser and OS stalls on local or unreachable addresses.',
      traceSteps: {
        step1: 'Private / Plain host',
        step2: 'BuiltinSelfBypass',
        step3: 'Custom / Temp OAuth',
        step4: '.ru / .рф / .by + RUDirect',
        step5: 'AIAndIDEDomains',
        step6: 'Default fallthrough',
      },
      reasons: {
        empty: 'Enter a domain name or local IP address to inspect its route.',
        privateIp: 'Step 1 (Private / Plain): local or private literal ({rule}) always bypasses the proxy (DIRECT).',
        selfBypass: 'Step 2 (BuiltinSelfBypassDomains): matched {rule} so local requests never loop back.',
        ccTld: 'Step 4 (ccTLD): domestic suffix ({rule}) always connects directly through your ISP.',
        ruDirect: 'Step 4 (RUDirectDomains): matched {rule} and connects DIRECT without proxy.',
        aiAndIde: 'Step 5 (AIAndIDEDomains): matched {rule} — routed through the PWP-5 Chrome uTLS gateway.',
        defaultDirect: 'Step 6 (Default DIRECT): outside AIAndIDEDomains; defaults to DIRECT (add to Custom Domains if needed).',
      },
      modes: [
        {
          id: 'pac',
          title: 'Selective (Smart PAC)',
          badge: 'Default',
          isDefault: true,
          description: 'Proxies AI platforms, IDEs, package registries (npm, PyPI, ghcr.io), and your custom domains. Domestic sites, .ru/.рф, YouTube, and Discord stay direct while Telegram uses local SOCKS5.',
          specs: [
            { label: 'HTTP PAC', value: ':17890' },
            { label: 'SOCKS5', value: ':17891' },
            { label: 'IDE Env', value: 'AG_LS_PROXY' },
          ],
        },
        {
          id: 'tun',
          title: 'Full PC (Wintun TUN)',
          badge: 'L3 Driver',
          description: 'Optional Wintun virtual adapter on Windows for CLI tools and child processes that ignore WinINet PAC rules, keeping LAN routes direct with 4-step driver self-healing.',
          specs: [
            { label: 'Stack', value: 'IPv4 TCP / DNS' },
            { label: 'Scope', value: 'LAN Bypass' },
            { label: 'Recovery', value: '4-Step Self-Heal' },
          ],
        },
      ],
    },
    interfaceShowcase: {
      sectionTitle: 'Native Win32 UI written in pure Go',
      sectionLead: 'Rewritten in v4.2 from Wails and React to native Win32 GDI with ClearType. Binary size dropped from 16.3 MB to {size}.',
      runtimeLabel: 'UI Runtime',
      runtimeValue: 'Win32 GDI + ClearType',
      depsLabel: 'Node.js / WebView2',
      depsValue: '0 MB',
      lightboxKicker: 'WIN32 GDI 1:1',
      zoomActionText: 'Inspect 1:1',
      screenshots: [
        {
          id: 'dark',
          src: './ui.png',
          width: 720,
          height: 492,
          tabTitle: 'Dark Carbon',
          tabMeta: '#0A0A0A',
          alt: 'PixelTunnel v4.2 main Win32 window in Dark Carbon theme on Windows',
          caption: 'Main Win32 window in Dark Carbon (#0A0A0A, Russian desktop UI): live ASCII prism, PAC/TUN switch, exit region picker, and one-click Telegram SOCKS5 setup.',
        },
        {
          id: 'light',
          src: './ui-light.png',
          width: 720,
          height: 492,
          tabTitle: 'Warm Paper',
          tabMeta: '#F7F7F5',
          alt: 'PixelTunnel v4.2 main Win32 window in Warm Paper light theme on Windows',
          caption: 'Warm Paper (#F7F7F5) light theme: crisp high-contrast controls, live channel metrics, and one-click Telegram SOCKS5 card.',
        },
        {
          id: 'diag',
          src: './ui-diag.png',
          width: 720,
          height: 492,
          tabTitle: 'Diagnostics 3.0',
          tabMeta: 'X-Ray & AutoFix',
          alt: 'PixelTunnel v4.2 Diagnostics 3.0 screen showing Antigravity, Gemini API, Claude checks and AutoFix button',
          caption: 'Diagnostics 3.0: parallel Antigravity, Gemini API, Claude, and Telegram probes, X-Ray reachability matrix, and AutoFix.',
        },
      ],
    },
    install: {
      sectionTitle: 'Install, CLI, and checksum verification',
      sectionLead: 'Works out of the box with free servers. Existing v3.1.0 PRO keys and custom domains migrate automatically.',
      tabs: {
        win: 'Windows x64',
        unix: 'macOS & Linux',
        wsl: 'CLI & WSL2',
        src: 'Build from source',
      },
      copied: 'Copied',
      copyFailed: 'Copy failed',
      win: {
        steps: [
          'Download PixelTunnel_v4.exe from GitHub Releases.',
          'Run the executable and click Start Tunnel. No license key required.',
          'Verify the SHA-256 checksum in PowerShell against the official release digest:',
        ],
        releasesLinkLabel: 'GitHub Releases',
        hashCommandLabel: 'Verify SHA-256 in PowerShell',
        expectedHashLabel: 'Expected SHA-256 ({version})',
        verifyCard: {
          title: 'Why Windows SmartScreen shows a warning',
          body: 'The release binary is compiled from open-source Go without a commercial EV code-signing certificate, so SmartScreen prompts on unknown .exe downloads. Before running it, compare the SHA-256 digest against SHA256SUMS.txt, audit src/ on GitHub, or compile locally.',
          actionSha: 'Open SHA256SUMS.txt',
          actionSource: 'Inspect src/ on GitHub',
          actionBuild: 'Build from source',
        },
      },
      unix: {
        description: 'Detects your architecture (Apple Silicon, Intel, Linux x64, and ARM64), downloads the binary, verifies SHA256SUMS.txt, and registers pixeltunnel://:',
        installCmdLabel: 'One-line installer',
        cliCmdsLabel: 'Core CLI commands',
        cliBlock: [
          'pixeltunnel start            # starts the tunnel, HTTP/PAC (:17890), and SOCKS5h (:17891)',
          'pixeltunnel status           # active exit node, transport, and latency',
          'pixeltunnel doctor           # checks network, DPI, and AI API reachability',
          'eval "$(pixeltunnel env)"    # exports HTTP_PROXY, HTTPS_PROXY, ALL_PROXY, and AG_LS_PROXY',
        ].join('\n'),
      },
      wsl: {
        description: 'Export proxy environment variables in PowerShell for Claude Code, Codex CLI, or Gemini CLI, or run eval "$(pixeltunnel env)" on Linux, macOS, and WSL2:',
        psCmdLabel: 'PowerShell proxy environment',
        securityNote: 'On WSL2, the local bridge listens strictly on the vEthernet (WSL) virtual subnet (172.16.0.0/12) and never binds publicly to 0.0.0.0.',
      },
      src: {
        description: 'Requires only Go 1.26+ (CGO_ENABLED=0). No C compiler or Node.js toolchain needed:',
        buildCmdLabel: 'Build Windows executable',
        testCmdLabel: 'Run offline Go test suite',
      },
    },
    release: {
      versionTagLabel: 'Release',
      title: 'What changed in {version}',
      changelogCta: 'Read full Changelog',
      highlights: [
        {
          id: 'cross-os-cli',
          title: 'Cross-platform Linux/macOS CLI and multi-arch releases',
          body: 'Added start, stop, status, doctor, env, and activate commands (HTTP/PAC :17890, SOCKS5h :17891), atomic 0600 runtime.json, and ELF/Mach-O self-update verification across Linux and macOS (amd64/arm64).',
        },
        {
          id: 'google-terms-geo',
          title: 'Google Terms geolocation diagnostics',
          body: 'Bounded policies.google.com/terms probe flags blocked exit countries, isolates Windows WinINet registry checks from Linux/macOS CLI, and warns on custom_direct bypasses or TUN IPv6 leaks.',
        },
        {
          id: 'fi-cluster-manifest',
          title: 'FI default cluster routing and manifest v179606031',
          body: 'Switched DefaultHost and manifest priority to FI (78.17.144.143), added policies.google.com and google.com to AIAndIDEDomains, and published signed manifest v179606031.',
        },
      ],
    },
    faq: {
      sectionTitle: 'Frequently asked questions',
      sectionLead: 'Free exit nodes, Zapret coexistence, Windows SmartScreen, and reproducible builds.',
      items: [
        {
          id: 'keys',
          question: 'Do I need a license key or subscription?',
          answer: 'No. New paid keys are discontinued and free exit nodes work out of the box with no time limits. Existing v3.1.0 PRO keys migrate automatically or via pixeltunnel activate.',
        },
        {
          id: 'zapret',
          question: 'Does PixelTunnel conflict with Zapret or GoodbyeDPI?',
          answer: 'No. In Smart PAC mode, YouTube and Discord fall through to DIRECT by default. On startup, PixelTunnel detects winws.exe or WinDivert drivers and switches its own TLS to No-Split mode.',
        },
        {
          id: 'smartscreen',
          question: 'Why does Windows Defender or SmartScreen show a warning?',
          answer: 'The binary is not signed with a commercial EV certificate, so SmartScreen prompts on unknown .exe files. Verify the SHA-256 hash against SHA256SUMS.txt or build directly from src/.',
        },
        {
          id: 'integrity',
          question: 'How are source integrity and server manifests verified?',
          answer: 'All client code is open in src/ and release binaries compile in pure Go. The node manifest (nodes_v3.enc) is verified using an embedded ECDSA P-256 public key with anti-rollback checks.',
        },
        {
          id: 'donate',
          question: 'How can I support the free servers?',
          answer: 'Star the repository on GitHub or help cover exit-node hosting costs on the donation page.',
          ctaLabel: 'Support free servers (ai.pixelstore.space/donate)',
          ctaHref: RELEASE_CONFIG.links.donate,
        },
      ],
    },
    finalCta: {
      title: 'Up and running in under a minute',
      lead: 'Download the standalone Windows binary or install the CLI on macOS and Linux. Free and open source.',
      primaryCta: 'Download PixelTunnel_v4.exe',
      secondaryCta: 'Install on macOS / Linux',
      shaLink: 'Verify SHA256SUMS.txt',
      releasesLink: 'All GitHub Releases',
    },
    footer: {
      tagline: 'PixelTunnel — Open-Source Antigravity Unlocker',
      links: {
        github: 'GitHub',
        releases: 'Releases',
        telegram: 'Telegram',
        pixelstore: 'pixelstore.space',
        donate: 'Donate',
      },
    },
    commandPalette: {
      dialogTitle: 'Command palette and Smart PAC checker',
      placeholder: 'Section, OS tab, action, or any domain for Smart PAC…',
      empty: 'No matching commands. Type any domain (e.g. discord.com) to evaluate Smart PAC.',
      footNav: 'Arrows select / Enter run / Esc close',
      footPac: 'Type any domain for live Smart PAC',
      groups: {
        pac: 'Live Smart PAC Evaluation',
        sections: 'Page Sections',
        tabs: 'Interface & OS Tabs',
        presets: 'Smart PAC Presets',
        actions: 'Actions',
      },
      pacSubTemplate: 'Inspect in Smart PAC workbench (Step {step})',
      sectionSubs: {
        features: 'Diagnostics X-Ray, region errors, PWP-5 transport',
        routing: 'Zero-DNS Smart PAC Inspector and Wintun TUN',
        interface: 'Native Win32 GDI screenshots at 1:1 scale',
        install: 'Windows x64, macOS, Linux, WSL2, and SHA-256 verification',
        faq: 'Free servers, Zapret, SmartScreen, and source verification',
      },
      actions: {
        toggleTheme: 'Toggle theme (Carbon Dark / Warm Paper)',
        switchLang: 'Переключить язык на русский (RU)',
        togglePrism: 'Pause / resume ASCII prism',
        downloadWin: 'Download PixelTunnel_v4.exe for Windows',
        openGithub: 'Open GitHub repository',
        openChangelog: 'Open Release Changelog',
      },
    },
  },
};

export function buildSoftwareApplicationJsonLd(version = RELEASE_CONFIG.fallback.version) {
  return {
    '@context': 'https://schema.org',
    '@type': 'SoftwareApplication',
    name: 'PixelTunnel (Antigravity Unlocker)',
    applicationCategory: 'DeveloperApplication',
    operatingSystem: 'Windows 10, Windows 11, macOS, Linux',
    softwareVersion: version.replace(/^v/i, ''),
    url: RELEASE_CONFIG.siteBaseUrl,
    downloadUrl: RELEASE_CONFIG.fallback.downloadUrl,
    image: RELEASE_CONFIG.ogImageUrl,
    license: 'https://github.com/keenfolk1-lgtm/antigravity-unlocker',
    offers: {
      '@type': 'Offer',
      price: '0',
      priceCurrency: 'USD',
    },
    description: CONTENT.en.meta.description,
  };
}

export function buildFaqPageJsonLd(locale: Locale = 'ru') {
  return {
    '@context': 'https://schema.org',
    '@type': 'FAQPage',
    mainEntity: CONTENT[locale].faq.items.map((item) => ({
      '@type': 'Question',
      name: item.question,
      acceptedAnswer: {
        '@type': 'Answer',
        text: item.answer,
      },
    })),
  };
}

export const DEFAULT_SEO_JSON_LD = [
  buildSoftwareApplicationJsonLd(RELEASE_CONFIG.fallback.version),
  buildFaqPageJsonLd('ru'),
] as const;
