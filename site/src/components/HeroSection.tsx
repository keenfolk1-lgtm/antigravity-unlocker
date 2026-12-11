import type { ReactNode } from 'react';
import { Check, Code2, Copy, Download, ShieldCheck, Terminal } from 'lucide-react';
import {
  formatShortSha,
  interpolateTemplate,
  RELEASE_CONFIG,
  type ReleaseInfo,
  type SiteContent,
} from '../data/content';
import { jumpToSection } from '../lib/scrollToSection';
import { useCopy } from '../lib/useCopy';

export interface HeroSectionProps {
  content: SiteContent;
  release: ReleaseInfo;
  sizeFormatted: string;
  onSelectUnixInstall: () => void;
  onJumpToVerify: () => void;
  heroDemo: ReactNode;
}

export function HeroSection({
  content,
  release,
  sizeFormatted,
  onSelectUnixInstall,
  onJumpToVerify,
  heroDemo,
}: HeroSectionProps) {
  const { copiedId, copy } = useCopy();
  const isShaCopied = copiedId === 'hero-sha';

  const leadText = interpolateTemplate(content.hero.lead, { size: sizeFormatted });

  return (
    <section className="band band-hero" id="top">
      <div className="container hero-grid">
        <div className="hero-copy">
          <div className="hero-status-tag">
            <span className="status-dot-ok" aria-hidden="true" />
            <span>{content.hero.statusTag}</span>
          </div>

          <h1>{content.hero.title}</h1>
          <p className="hero-lead">{leadText}</p>

          <div className="hero-actions">
            <a className="btn-primary" id="hero-download-btn" href={release.downloadUrl}>
              <Download size={16} strokeWidth={2.1} aria-hidden="true" />
              <span>{content.hero.primaryCta}</span>
              <span className="btn-meta tabular" id="hero-win-size">
                {sizeFormatted}
              </span>
            </a>

            <a
              className="btn-secondary"
              href="#install"
              id="hero-unix-btn"
              onClick={(e) => {
                e.preventDefault();
                onSelectUnixInstall();
                jumpToSection('install', true);
              }}
            >
              <Terminal size={15} strokeWidth={2} aria-hidden="true" />
              <span>{content.hero.secondaryCta}</span>
            </a>
          </div>

          <div className="hero-trust-strip">
            <span className="trust-item">
              <Check size={14} strokeWidth={2.4} aria-hidden="true" className="ok-ink" />
              <span>{content.hero.trust.freeLabel}</span>
            </span>

            <a
              className="trust-item trust-source-link"
              href={RELEASE_CONFIG.links.sourceDir}
              target="_blank"
              rel="noopener noreferrer"
            >
              <Code2 size={14} strokeWidth={2} aria-hidden="true" />
              <span>{content.hero.trust.openSourceLabel}</span>
            </a>

            <button
              type="button"
              className={`trust-sha-pill mono${isShaCopied ? ' is-copied' : ''}`}
              aria-label={content.a11y.copyShaLabel}
              onClick={() => copy('hero-sha', release.sha256)}
            >
              <span>
                {isShaCopied
                  ? content.hero.trust.shaCopied
                  : `${content.hero.trust.shaPrefix}: ${formatShortSha(release.sha256, 12)}`}
              </span>
              {isShaCopied ? (
                <Check size={12} strokeWidth={2.3} aria-hidden="true" />
              ) : (
                <Copy size={12} strokeWidth={2} aria-hidden="true" />
              )}
            </button>

            <a
              className="trust-sums-link mono"
              href={RELEASE_CONFIG.links.shaSums}
              target="_blank"
              rel="noopener noreferrer"
            >
              {content.hero.trust.shaSumsLink}
            </a>

            <a
              className="trust-verify-link"
              href="#install-verify"
              onClick={(e) => {
                e.preventDefault();
                onJumpToVerify();
                window.requestAnimationFrame(() => jumpToSection('install-verify', true));
              }}
            >
              <ShieldCheck size={14} strokeWidth={2} aria-hidden="true" />
              <span>{content.hero.trust.smartScreenLink}</span>
            </a>
          </div>
        </div>

        <div className="hero-stage">
          <div className="stageshow-frame hero-stageshow-frame">{heroDemo}</div>
        </div>
      </div>
    </section>
  );
}
