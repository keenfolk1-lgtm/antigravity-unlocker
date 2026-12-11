import { Download, Terminal } from 'lucide-react';
import { RELEASE_CONFIG, type ReleaseInfo, type SiteContent } from '../data/content';
import { jumpToSection } from '../lib/scrollToSection';

export interface FinalCtaProps {
  content: SiteContent;
  release: ReleaseInfo;
  sizeFormatted: string;
  onSelectUnixInstall: () => void;
}

export function FinalCta({
  content,
  release,
  sizeFormatted,
  onSelectUnixInstall,
}: FinalCtaProps) {
  const { finalCta } = content;

  return (
    <section className="band band-final-cta" aria-labelledby="final-cta-heading">
      <div className="container">
        <div className="final-cta-panel">
          <div className="final-cta-copy">
            <h2 id="final-cta-heading">{finalCta.title}</h2>
            <p>{finalCta.lead}</p>
          </div>

          <div className="final-cta-right">
            <div className="final-cta-actions">
              <a className="btn-primary" href={release.downloadUrl}>
                <Download size={16} strokeWidth={2.1} aria-hidden="true" />
                <span>{finalCta.primaryCta}</span>
                <span className="btn-meta tabular">{sizeFormatted}</span>
              </a>

              <a
                className="btn-secondary"
                href="#install"
                onClick={(e) => {
                  e.preventDefault();
                  onSelectUnixInstall();
                  jumpToSection('install', true);
                }}
              >
                <Terminal size={15} strokeWidth={2} aria-hidden="true" />
                <span>{finalCta.secondaryCta}</span>
              </a>
            </div>

            <div className="final-cta-meta">
              <a
                className="mono"
                href={RELEASE_CONFIG.links.shaSums}
                target="_blank"
                rel="noopener noreferrer"
              >
                {finalCta.shaLink}
              </a>
              <a
                href={RELEASE_CONFIG.links.releases}
                target="_blank"
                rel="noopener noreferrer"
              >
                {finalCta.releasesLink}
              </a>
            </div>
          </div>
        </div>
      </div>
    </section>
  );
}
