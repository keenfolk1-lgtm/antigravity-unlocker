import { useEffect, useRef, useState } from 'react';
import { Maximize2, X } from 'lucide-react';
import {
  interpolateTemplate,
  type InterfaceScreenshot,
  type InterfaceTabId,
  type SiteContent,
} from '../data/content';

export interface InterfaceShowcaseProps {
  content: SiteContent;
  sizeFormatted: string;
  activeTab: InterfaceTabId;
  onSelectTab: (tab: InterfaceTabId) => void;
}

export function InterfaceShowcase({
  content,
  sizeFormatted,
  activeTab,
  onSelectTab,
}: InterfaceShowcaseProps) {
  const [lightboxItem, setLightboxItem] = useState<InterfaceScreenshot | null>(null);
  const returnFocusRef = useRef<HTMLElement | null>(null);
  const closeBtnRef = useRef<HTMLButtonElement | null>(null);

  const { interfaceShowcase: ui, a11y } = content;
  const currentTab = ui.screenshots.find((t) => t.id === activeTab) ?? ui.screenshots[0];
  const leadText = interpolateTemplate(ui.sectionLead, { size: sizeFormatted });

  useEffect(() => {
    if (!lightboxItem) return;
    const id = window.requestAnimationFrame(() => closeBtnRef.current?.focus());
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.preventDefault();
        e.stopPropagation();
        setLightboxItem(null);
      }
    };
    window.addEventListener('keydown', onKeyDown, true);
    return () => {
      window.cancelAnimationFrame(id);
      window.removeEventListener('keydown', onKeyDown, true);
      if (returnFocusRef.current) {
        returnFocusRef.current.focus({ preventScroll: true });
        returnFocusRef.current = null;
      }
    };
  }, [lightboxItem]);

  const openLightbox = (item: InterfaceScreenshot) => {
    returnFocusRef.current = document.activeElement as HTMLElement | null;
    setLightboxItem(item);
  };

  return (
    <section
      className="band band-interface"
      id="interface"
      aria-labelledby="interface-heading"
    >
      <div className="container">
        <div className="grid-12 interface-spread">
          <div className="col-4 interface-aside">
            <h2 id="interface-heading">{ui.sectionTitle}</h2>
            <p className="rail-sub">{leadText}</p>

            <div
              className="vertical-tablist"
              role="tablist"
              aria-orientation="vertical"
              aria-label={a11y.interfaceTabsLabel}
            >
              {ui.screenshots.map((tab) => (
                <button
                  key={tab.id}
                  type="button"
                  role="tab"
                  id={`tab-ui-${tab.id}`}
                  aria-selected={currentTab.id === tab.id}
                  className={`tab-btn${currentTab.id === tab.id ? ' is-active' : ''}`}
                  onClick={() => onSelectTab(tab.id)}
                >
                  <span className="tab-btn-title">{tab.tabTitle}</span>
                  <span className="tab-btn-meta mono">{tab.tabMeta}</span>
                </button>
              ))}
            </div>

            <dl className="gdi-colophon mono">
              <div>
                <dt>{ui.runtimeLabel}</dt>
                <dd>{ui.runtimeValue}</dd>
              </div>
              <div>
                <dt>{ui.depsLabel}</dt>
                <dd>{ui.depsValue}</dd>
              </div>
            </dl>
          </div>

          <div className="col-8 interface-stage">
            <figure
              className="plate-frame"
              role="tabpanel"
              aria-labelledby={`tab-ui-${currentTab.id}`}
            >
              <div className="plate-canvas">
                <img
                  src={currentTab.src}
                  alt={currentTab.alt}
                  width={currentTab.width}
                  height={currentTab.height}
                  decoding="async"
                  onClick={() => openLightbox(currentTab)}
                />
                <button
                  type="button"
                  className="plate-zoom-btn"
                  aria-label={a11y.zoomScreenshotLabel}
                  onClick={() => openLightbox(currentTab)}
                >
                  <Maximize2 size={15} strokeWidth={2} aria-hidden="true" />
                  <span>{ui.zoomActionText}</span>
                </button>
              </div>
              <figcaption>{currentTab.caption}</figcaption>
            </figure>
          </div>
        </div>
      </div>

      {lightboxItem ? (
        <div
          className="modal-backdrop"
          onClick={(e) => {
            if (e.target === e.currentTarget) setLightboxItem(null);
          }}
        >
          <div
            id="ui-lightbox"
            className="instrument-dialog lightbox-dialog"
            role="dialog"
            aria-modal="true"
            aria-labelledby="lightbox-title"
          >
            <div className="lightbox-head">
              <div className="lightbox-title-wrap">
                <span className="lightbox-kicker mono">{ui.lightboxKicker}</span>
                <h3 id="lightbox-title">
                  {lightboxItem.tabTitle} ({lightboxItem.tabMeta})
                </h3>
              </div>
              <button
                ref={closeBtnRef}
                type="button"
                className="dialog-close-btn"
                id="lightbox-close"
                aria-label={a11y.closeDialogLabel}
                onClick={() => setLightboxItem(null)}
              >
                <X size={16} strokeWidth={2} aria-hidden="true" />
              </button>
            </div>
            <div className="lightbox-stage">
              <img src={lightboxItem.src} alt={lightboxItem.alt} />
            </div>
            <p className="lightbox-caption">{lightboxItem.caption}</p>
          </div>
        </div>
      ) : null}
    </section>
  );
}
