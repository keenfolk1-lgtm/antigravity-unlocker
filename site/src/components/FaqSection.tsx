import { ChevronDown, ExternalLink } from 'lucide-react';
import {
  interpolateTemplate,
  RELEASE_CONFIG,
  type SiteContent,
} from '../data/content';

export interface FaqSectionProps {
  content: SiteContent;
  version: string;
}

export function FaqSection({ content, version }: FaqSectionProps) {
  const { release, faq } = content;
  const releaseTitle = interpolateTemplate(release.title, { version });

  return (
    <>
      <section className="band band-changelog" aria-labelledby="release-heading">
        <div className="container grid-12">
          <div className="col-4 section-rail">
            <span className="release-pill mono">
              {release.versionTagLabel} {version}
            </span>
            <h2 id="release-heading">{releaseTitle}</h2>
            <a
              className="rail-link"
              href={RELEASE_CONFIG.links.changelog}
              target="_blank"
              rel="noopener noreferrer"
            >
              <span>{release.changelogCta}</span>
              <ExternalLink size={14} strokeWidth={2} aria-hidden="true" />
            </a>
          </div>

          <div className="col-8 changelog-rows">
            {release.highlights.map((item) => (
              <article key={item.id} className="changelog-row">
                <h3>{item.title}</h3>
                <p>{item.body}</p>
              </article>
            ))}
          </div>
        </div>
      </section>

      <section className="band band-faq" id="faq" aria-labelledby="faq-heading">
        <div className="container grid-12">
          <div className="col-4 section-rail">
            <h2 id="faq-heading">{faq.sectionTitle}</h2>
            <p className="rail-sub">{faq.sectionLead}</p>
          </div>

          <div className="col-8 faq-ledger">
            {faq.items.map((item, idx) => (
              <details key={item.id} open={idx === 0}>
                <summary>
                  <span>{item.question}</span>
                  <ChevronDown
                    size={18}
                    strokeWidth={2}
                    className="faq-chevron"
                    aria-hidden="true"
                  />
                </summary>
                <div className="faq-body">
                  <p>{item.answer}</p>
                  {item.ctaLabel && item.ctaHref ? (
                    <div className="faq-action-row">
                      <a
                        className="btn-secondary"
                        href={item.ctaHref}
                        target="_blank"
                        rel="noopener noreferrer"
                      >
                        <span>{item.ctaLabel}</span>
                        <ExternalLink size={14} strokeWidth={2} aria-hidden="true" />
                      </a>
                    </div>
                  ) : null}
                </div>
              </details>
            ))}
          </div>
        </div>
      </section>
    </>
  );
}
