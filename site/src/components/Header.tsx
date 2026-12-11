import { useEffect, useState } from 'react';
import { Github, Moon, Search, Sun } from 'lucide-react';
import { RELEASE_CONFIG, type Locale, type SiteContent, type ThemeMode } from '../data/content';
import { jumpToSection } from '../lib/scrollToSection';

export interface HeaderProps {
  content: SiteContent;
  version: string;
  theme: ThemeMode;
  lang: Locale;
  activeSectionId: string;
  onToggleTheme: () => void;
  onToggleLang: () => void;
  onOpenCommandPalette: () => void;
}

export function Header({
  content,
  version,
  theme,
  lang,
  activeSectionId,
  onToggleTheme,
  onToggleLang,
  onOpenCommandPalette,
}: HeaderProps) {
  const [shortcutHint, setShortcutHint] = useState('Ctrl+K');

  useEffect(() => {
    const isApple = /Mac|iPhone|iPad|iPod/i.test(navigator.platform || navigator.userAgent || '');
    setShortcutHint(isApple ? '⌘K' : 'Ctrl+K');
  }, []);

  const handleNavClick = (e: React.MouseEvent<HTMLAnchorElement>, id: string) => {
    if (e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) return;
    e.preventDefault();
    jumpToSection(id, true);
  };

  return (
    <>
      <a className="skip-link" href="#main-content">
        {content.a11y.skipLink}
      </a>
      <header className="site-header">
        <div className="container header-inner">
          <div className="brand-cluster">
            <a
              className="brand"
              href="#top"
              aria-label={content.a11y.brandHomeLabel}
              onClick={(e) => handleNavClick(e, 'top')}
            >
              <img
                src="./avatar.png"
                alt={content.a11y.brandLogoAlt}
                width={24}
                height={24}
              />
              <span className="brand-name">PixelTunnel</span>
            </a>
            <span className="version-pill mono" id="nav-version">
              {version}
            </span>
          </div>

          <nav className="main-nav" aria-label={content.a11y.navLabel}>
            {content.header.nav.map((item) => (
              <a
                key={item.id}
                href={item.href}
                aria-current={activeSectionId === item.id ? 'location' : undefined}
                onClick={(e) => handleNavClick(e, item.id)}
              >
                {item.label}
              </a>
            ))}
          </nav>

          <div className="header-actions">
            <button
              type="button"
              className="ctrl-btn cmdk-trigger"
              id="cmdk-trigger"
              aria-label={content.a11y.openSearchLabel}
              onClick={onOpenCommandPalette}
            >
              <Search size={15} strokeWidth={2} aria-hidden="true" />
              <span className="cmdk-trigger-label">{content.header.searchLabel}</span>
              <kbd className="cmdk-kbd mono">{shortcutHint}</kbd>
            </button>

            <button
              type="button"
              className="ctrl-btn lang-btn mono"
              id="lang-toggle"
              aria-label={
                lang === 'en' ? 'Switch language to Russian' : content.a11y.switchLangLabel
              }
              onClick={onToggleLang}
            >
              {content.header.langToggleText}
            </button>

            <button
              type="button"
              className="ctrl-btn theme-btn"
              id="theme-toggle"
              aria-label={
                theme === 'dark'
                  ? content.a11y.switchToLightLabel
                  : content.a11y.switchToDarkLabel
              }
              onClick={onToggleTheme}
            >
              {theme === 'dark' ? (
                <Sun size={17} strokeWidth={2} aria-hidden="true" />
              ) : (
                <Moon size={17} strokeWidth={2} aria-hidden="true" />
              )}
            </button>

            <a
              className="ctrl-btn gh-link"
              href={RELEASE_CONFIG.links.repo}
              target="_blank"
              rel="noopener noreferrer"
              aria-label={content.a11y.githubLinkLabel}
            >
              <Github size={16} strokeWidth={2} aria-hidden="true" />
              <span className="gh-link-label">{content.header.githubLabel}</span>
            </a>
          </div>
        </div>

        <nav className="mobile-nav" aria-label={content.a11y.mobileNavLabel}>
          <div className="container mobile-nav-track">
            {content.header.nav.map((item) => (
              <a
                key={item.id}
                href={item.href}
                aria-current={activeSectionId === item.id ? 'location' : undefined}
                onClick={(e) => handleNavClick(e, item.id)}
              >
                {item.label}
              </a>
            ))}
          </div>
        </nav>
      </header>
    </>
  );
}
