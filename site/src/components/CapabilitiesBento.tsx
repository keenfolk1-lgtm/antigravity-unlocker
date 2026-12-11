import type { ReactNode } from 'react';
import { SUPPORTED_APPS, type SiteContent } from '../data/content';

export interface CapabilitiesBentoProps {
  content: SiteContent;
  diagnosticsDemo: ReactNode;
  splitTunnelDemo: ReactNode;
}

export function CapabilitiesBento({
  content,
  diagnosticsDemo,
  splitTunnelDemo,
}: CapabilitiesBentoProps) {
  const { bento } = content;

  return (
    <section
      className="band band-capabilities"
      id="features"
      aria-labelledby="features-heading"
    >
      <div className="container">
        <div className="section-head">
          <h2 id="features-heading">{bento.sectionTitle}</h2>
          <p className="section-sub">{bento.sectionLead}</p>
        </div>

        <div className="bento-demos-grid">
          <article className="bento-card bento-demo-card">
            <div className="bento-card-head">
              <h3>{bento.diagnosticsCard.title}</h3>
              <p>{bento.diagnosticsCard.lead}</p>
            </div>
            <div className="bento-demo-stage">{diagnosticsDemo}</div>
          </article>

          <article className="bento-card bento-demo-card">
            <div className="bento-card-head">
              <h3>{bento.splitTunnelCard.title}</h3>
              <p>{bento.splitTunnelCard.lead}</p>
            </div>
            <div className="bento-demo-stage">{splitTunnelDemo}</div>
          </article>
        </div>

        <div className="bento-lower-grid">
          <article className="bento-card bento-errors-card">
            <div className="bento-card-body">
              <h3>{bento.errorsCard.title}</h3>
              <p className="bento-card-lead">{bento.errorsCard.lead}</p>
              <ul className="error-ledger">
                {bento.errorsCard.items.map((item) => (
                  <li key={item.code}>
                    <span className="error-code mono">{item.code}</span>
                    <span className="error-ctx">{item.context}</span>
                  </li>
                ))}
              </ul>
            </div>
          </article>

          <article className="bento-card bento-apps-card">
            <div className="bento-card-body">
              <h3>{bento.appsCard.title}</h3>
              <p className="bento-card-lead">{bento.appsCard.lead}</p>
              <ul className="catalog-columns">
                {SUPPORTED_APPS.map((app) => (
                  <li key={app}>{app}</li>
                ))}
              </ul>
              <p className="bento-apps-note">{bento.appsCard.note}</p>
            </div>
          </article>
        </div>
      </div>
    </section>
  );
}
