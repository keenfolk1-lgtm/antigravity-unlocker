import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  CONTENT,
  formatBinarySize,
  RELEASE_CONFIG,
  type InstallTabId,
  type InterfaceTabId,
  type Locale,
  type ReleaseInfo,
  type ThemeMode,
} from './data/content';
import { fetchLatestRelease } from './lib/githubRelease';
import { jumpToSection } from './lib/scrollToSection';
import { usePrefersReducedMotion } from './lib/usePrefersReducedMotion';
import { DiagnosticsDemo, HeroDemo, SplitTunnelDemo } from './stageshow';
import { CapabilitiesBento } from './components/CapabilitiesBento';
import { CommandPalette, type CommandItem } from './components/CommandPalette';
import { FaqSection } from './components/FaqSection';
import { FinalCta } from './components/FinalCta';
import { Footer } from './components/Footer';
import { Header } from './components/Header';
import { HeroSection } from './components/HeroSection';
import { InstallSection } from './components/InstallSection';
import { InterfaceShowcase } from './components/InterfaceShowcase';
import { SmartPacInspector } from './components/SmartPacInspector';
import { SpecStrip } from './components/SpecStrip';
import { TransportAndPrism } from './components/TransportAndPrism';

const SPY_IDS = ['features', 'routing', 'interface', 'install', 'faq'] as const;

function getInitialTheme(): ThemeMode {
  if (typeof document !== 'undefined') {
    const attr = document.documentElement.dataset.theme;
    if (attr === 'light' || attr === 'dark') return attr;
  }
  return 'dark';
}

function getInitialLang(): Locale {
  if (typeof document !== 'undefined') {
    return document.documentElement.lang === 'en' ? 'en' : 'ru';
  }
  return 'ru';
}

export default function App() {
  const reducedMotion = usePrefersReducedMotion();
  const [theme, setTheme] = useState<ThemeMode>(getInitialTheme);
  const [lang, setLang] = useState<Locale>(getInitialLang);
  const [release, setRelease] = useState<ReleaseInfo>(RELEASE_CONFIG.fallback);
  const [activeSectionId, setActiveSectionId] = useState<string>('');
  const [activeInstallTab, setActiveInstallTab] = useState<InstallTabId>('win');
  const [activeInterfaceTab, setActiveInterfaceTab] = useState<InterfaceTabId>('dark');
  const [prismPaused, setPrismPaused] = useState<boolean>(reducedMotion);
  const [cmdkOpen, setCmdkOpen] = useState<boolean>(false);
  const [pacJump, setPacJump] = useState<{ host?: string; trigger: number }>({ trigger: 0 });

  const content = CONTENT[lang];
  const sizeFormatted = formatBinarySize(release.sizeMbRaw, lang);

  // Sync reduced motion default for prism
  useEffect(() => {
    setPrismPaused(reducedMotion);
  }, [reducedMotion]);

  // Apply theme cleanly via data-theme + color-scheme
  useEffect(() => {
    document.documentElement.dataset.theme = theme;
    const metaCs = document.querySelector('meta[name="color-scheme"]');
    if (metaCs) metaCs.setAttribute('content', theme);
    try {
      localStorage.setItem('pt-theme', theme);
      localStorage.setItem('color-scheme', theme);
    } catch {
      // ignore storage errors
    }
  }, [theme]);

  // Apply locale cleanly to document title, lang, and meta description
  useEffect(() => {
    document.documentElement.lang = lang;
    document.title = content.meta.title;
    const descMeta = document.querySelector('meta[name="description"]');
    if (descMeta) descMeta.setAttribute('content', content.meta.description);
    try {
      localStorage.setItem('pt-lang', lang);
    } catch {
      // ignore storage errors
    }
  }, [content.meta.description, content.meta.title, lang]);

  // Silent live GitHub Releases API hydration (single source of truth)
  useEffect(() => {
    const ctrl = new AbortController();
    fetchLatestRelease(ctrl.signal).then((next) => {
      if (!ctrl.signal.aborted) {
        setRelease(next);
      }
    });
    return () => ctrl.abort();
  }, []);

  // Scroll-spy for active header nav item
  useEffect(() => {
    if (!('IntersectionObserver' in window)) return;
    const visible = new Set<string>();
    const sections = SPY_IDS.map((id) => document.getElementById(id)).filter(
      (el): el is HTMLElement => Boolean(el),
    );
    if (!sections.length) return;

    const io = new IntersectionObserver(
      (entries) => {
        for (const entry of entries) {
          if (entry.isIntersecting) visible.add(entry.target.id);
          else visible.delete(entry.target.id);
        }
        const firstVisible = sections.find((sec) => visible.has(sec.id));
        if (firstVisible) {
          setActiveSectionId(firstVisible.id);
        } else if (window.scrollY < 160) {
          setActiveSectionId('');
        }
      },
      { rootMargin: '-20% 0px -60% 0px', threshold: 0.01 },
    );

    for (const sec of sections) io.observe(sec);
    return () => io.disconnect();
  }, []);

  // Global Ctrl+K / Cmd+K and '/' Command Palette hotkeys
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      const key = (e.key || '').toLowerCase();
      if ((e.metaKey || e.ctrlKey) && key === 'k') {
        e.preventDefault();
        setCmdkOpen((prev) => !prev);
        return;
      }
      if (key === '/' && !e.metaKey && !e.ctrlKey && !e.altKey) {
        const active = document.activeElement as HTMLElement | null;
        const tag = active?.tagName ?? '';
        const isEditable =
          tag === 'INPUT' ||
          tag === 'TEXTAREA' ||
          tag === 'SELECT' ||
          Boolean(active?.isContentEditable);
        if (!isEditable && !cmdkOpen) {
          e.preventDefault();
          setCmdkOpen(true);
        }
      }
    };
    document.addEventListener('keydown', onKeyDown);
    return () => document.removeEventListener('keydown', onKeyDown);
  }, [cmdkOpen]);

  const toggleTheme = useCallback(() => {
    setTheme((prev) => (prev === 'dark' ? 'light' : 'dark'));
  }, []);

  const toggleLang = useCallback(() => {
    setLang((prev) => (prev === 'ru' ? 'en' : 'ru'));
  }, []);

  const togglePrismPause = useCallback(() => {
    setPrismPaused((prev) => !prev);
  }, []);

  const handleEvaluatePacHost = useCallback((host: string) => {
    setPacJump((prev) => ({ host, trigger: prev.trigger + 1 }));
    jumpToSection('routing', true);
  }, []);

  const handleSelectUnixInstall = useCallback(() => {
    setActiveInstallTab('unix');
  }, []);

  const handleJumpToVerify = useCallback(() => {
    setActiveInstallTab('win');
  }, []);

  const commandItems = useMemo<CommandItem[]>(() => {
    const cp = content.commandPalette;
    const sectionItems: CommandItem[] = content.header.nav.map((nav) => ({
      id: `sec-${nav.id}`,
      group: cp.groups.sections,
      title: nav.label,
      sub: cp.sectionSubs[nav.id],
      badge: nav.href,
      keywords: `${nav.id} ${nav.label} ${cp.sectionSubs[nav.id]}`,
      run: () => jumpToSection(nav.id, true),
    }));

    const tabItems: CommandItem[] = [
      {
        id: 'tab-win',
        group: cp.groups.tabs,
        title: content.install.tabs.win,
        sub: 'PixelTunnel_v4.exe + PowerShell SHA-256',
        badge: 'OS',
        keywords: 'windows exe powershell sha256 smartscreen',
        run: () => {
          setActiveInstallTab('win');
          jumpToSection('install', true);
        },
      },
      {
        id: 'tab-unix',
        group: cp.groups.tabs,
        title: content.install.tabs.unix,
        sub: 'install.sh / Apple Silicon / Intel / Linux',
        badge: 'OS',
        keywords: 'macos linux curl install.sh unix',
        run: () => {
          setActiveInstallTab('unix');
          jumpToSection('install', true);
        },
      },
      {
        id: 'tab-wsl',
        group: cp.groups.tabs,
        title: content.install.tabs.wsl,
        sub: 'HTTP_PROXY / HTTPS_PROXY / ALL_PROXY',
        badge: 'CLI',
        keywords: 'wsl wsl2 cli env proxy',
        run: () => {
          setActiveInstallTab('wsl');
          jumpToSection('install', true);
        },
      },
      {
        id: 'tab-src',
        group: cp.groups.tabs,
        title: content.install.tabs.src,
        sub: 'Go 1.26+ (CGO_ENABLED=0)',
        badge: 'SRC',
        keywords: 'source build go test',
        run: () => {
          setActiveInstallTab('src');
          jumpToSection('install', true);
        },
      },
      ...content.interfaceShowcase.screenshots.map((shot) => ({
        id: `tab-ui-${shot.id}`,
        group: cp.groups.tabs,
        title: shot.tabTitle,
        sub: shot.tabMeta,
        badge: 'UI',
        keywords: `ui screenshot ${shot.id} ${shot.tabTitle} ${shot.tabMeta}`,
        run: () => {
          setActiveInterfaceTab(shot.id);
          jumpToSection('interface', true);
        },
      })),
    ];

    const actionItems: CommandItem[] = [
      {
        id: 'act-theme',
        group: cp.groups.actions,
        title: cp.actions.toggleTheme,
        sub: theme === 'dark' ? 'Dark Carbon' : 'Warm Paper',
        badge: theme.toUpperCase(),
        keywords: 'theme dark light carbon paper тема',
        run: toggleTheme,
      },
      {
        id: 'act-lang',
        group: cp.groups.actions,
        title: cp.actions.switchLang,
        sub: `Active: ${lang.toUpperCase()}`,
        badge: lang === 'ru' ? 'EN' : 'RU',
        keywords: 'language ru en english russian язык',
        run: toggleLang,
      },
      {
        id: 'act-prism',
        group: cp.groups.actions,
        title: cp.actions.togglePrism,
        sub: 'src/internal/ui/prism.go',
        badge: prismPaused ? 'PLAY' : 'PAUSE',
        keywords: 'prism pause play animation призма пауза',
        run: togglePrismPause,
      },
      {
        id: 'act-dl',
        group: cp.groups.actions,
        title: cp.actions.downloadWin,
        sub: `${release.version} (${sizeFormatted})`,
        badge: '.EXE',
        keywords: 'download exe windows release скачать',
        run: () => window.open(release.downloadUrl, '_blank', 'noopener,noreferrer'),
      },
      {
        id: 'act-gh',
        group: cp.groups.actions,
        title: cp.actions.openGithub,
        sub: RELEASE_CONFIG.repoSlug,
        badge: 'GITHUB',
        keywords: 'github repo source code',
        run: () => window.open(RELEASE_CONFIG.links.repo, '_blank', 'noopener,noreferrer'),
      },
      {
        id: 'act-chg',
        group: cp.groups.actions,
        title: cp.actions.openChangelog,
        sub: 'CHANGELOG.md',
        badge: 'LOG',
        keywords: 'changelog release notes',
        run: () => window.open(RELEASE_CONFIG.links.changelog, '_blank', 'noopener,noreferrer'),
      },
    ];

    return [...sectionItems, ...tabItems, ...actionItems];
  }, [
    content,
    lang,
    prismPaused,
    release.downloadUrl,
    release.version,
    sizeFormatted,
    theme,
    toggleLang,
    togglePrismPause,
    toggleTheme,
  ]);

  return (
    <>
      <Header
        content={content}
        version={release.version}
        theme={theme}
        lang={lang}
        activeSectionId={activeSectionId}
        onToggleTheme={toggleTheme}
        onToggleLang={toggleLang}
        onOpenCommandPalette={() => setCmdkOpen(true)}
      />

      <main id="main-content">
        <HeroSection
          content={content}
          release={release}
          sizeFormatted={sizeFormatted}
          onSelectUnixInstall={handleSelectUnixInstall}
          onJumpToVerify={handleJumpToVerify}
          heroDemo={<HeroDemo theme={theme} lang={lang} />}
        />

        <SpecStrip content={content} sizeFormatted={sizeFormatted} />

        <CapabilitiesBento
          content={content}
          diagnosticsDemo={<DiagnosticsDemo theme={theme} lang={lang} />}
          splitTunnelDemo={<SplitTunnelDemo theme={theme} lang={lang} />}
        />

        <TransportAndPrism
          content={content}
          theme={theme}
          prismPaused={prismPaused}
          onTogglePrismPause={togglePrismPause}
        />

        <SmartPacInspector
          content={content}
          externalHost={pacJump.host}
          externalTrigger={pacJump.trigger}
        />

        <InterfaceShowcase
          content={content}
          sizeFormatted={sizeFormatted}
          activeTab={activeInterfaceTab}
          onSelectTab={setActiveInterfaceTab}
        />

        <InstallSection
          content={content}
          release={release}
          activeTab={activeInstallTab}
          onSelectTab={setActiveInstallTab}
        />

        <FaqSection content={content} version={release.version} />

        <FinalCta
          content={content}
          release={release}
          sizeFormatted={sizeFormatted}
          onSelectUnixInstall={handleSelectUnixInstall}
        />
      </main>

      <Footer content={content} />

      <CommandPalette
        content={content}
        isOpen={cmdkOpen}
        onClose={() => setCmdkOpen(false)}
        onEvaluatePacHost={handleEvaluatePacHost}
        items={commandItems}
      />
    </>
  );
}
