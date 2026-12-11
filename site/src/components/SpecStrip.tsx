import { interpolateTemplate, type SiteContent } from '../data/content';

export interface SpecStripProps {
  content: SiteContent;
  sizeFormatted: string;
}

export function SpecStrip({ content, sizeFormatted }: SpecStripProps) {
  return (
    <section className="band band-ledger" aria-label={content.a11y.specStripLabel}>
      <div className="container">
        <dl className="spec-ledger">
          {content.specs.map((item) => {
            const val = interpolateTemplate(item.value, { size: sizeFormatted });
            return (
              <div key={item.id} className="ledger-cell">
                <dt>{item.label}</dt>
                <dd
                  id={item.id === 'binary' ? 'spec-bin-size' : undefined}
                  className={item.monoValue ? 'mono' : 'tabular'}
                >
                  {val}
                </dd>
                <p className="ledger-note">{item.note}</p>
              </div>
            );
          })}
        </dl>
      </div>
    </section>
  );
}
