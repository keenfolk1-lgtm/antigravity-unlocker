import { useEffect, useRef, useState } from 'react';
import type { SiteContent, ThemeMode } from '../data/content';
import { renderPrismCanvas, type PrismMode } from '../lib/prismRenderer';
import { renderPwpCanvas, type PwpMode } from '../lib/pwpVisualizer';
import { usePrefersReducedMotion } from '../lib/usePrefersReducedMotion';

export interface TransportAndPrismProps {
  content: SiteContent;
  theme: ThemeMode;
  prismPaused: boolean;
  onTogglePrismPause: () => void;
}

export function TransportAndPrism({
  content,
  theme,
  prismPaused,
  onTogglePrismPause,
}: TransportAndPrismProps) {
  const reducedMotion = usePrefersReducedMotion();
  const [pwpMode, setPwpMode] = useState<PwpMode>('phantom');
  const [prismMode, setPrismMode] = useState<PrismMode>('connected');

  const pwpSectionRef = useRef<HTMLDivElement | null>(null);
  const pwpCanvasRef = useRef<HTMLCanvasElement | null>(null);
  const pwpInViewRef = useRef(true);
  const pwpTimeRef = useRef(1.2);

  const prismChamberRef = useRef<HTMLDivElement | null>(null);
  const prismCanvasRef = useRef<HTMLCanvasElement | null>(null);
  const prismReadoutRef = useRef<HTMLSpanElement | null>(null);
  const prismInViewRef = useRef(true);
  const prismTimeRef = useRef(0.85);
  const pointerRef = useRef({ active: false, x: 0.5, y: 0.5 });
  const rippleRef = useRef({ active: false, x: 0.5, y: 0.5, startMs: 0 });

  const isDark = theme === 'dark';
  const { transport, a11y } = content;

  useEffect(() => {
    const canvas = pwpCanvasRef.current;
    if (!canvas) return;

    let rafId = 0;
    let startMs = 0;

    const draw = (simSeconds: number) => {
      renderPwpCanvas(canvas, {
        mode: pwpMode,
        dark: isDark,
        simSeconds,
        boundaryLabel: transport.pwp.boundaryLabel,
        exitLabel: transport.pwp.exitLabel,
      });
    };

    const tick = (nowMs: number) => {
      if (reducedMotion || !pwpInViewRef.current || document.hidden) {
        rafId = 0;
        draw(pwpTimeRef.current);
        return;
      }
      if (!startMs) startMs = nowMs - (pwpTimeRef.current - 1.2) * 1000;
      const elapsed = (nowMs - startMs) / 1000 + 1.2;
      pwpTimeRef.current = elapsed;
      draw(elapsed);
      rafId = window.requestAnimationFrame(tick);
    };

    const ensureLoop = () => {
      if (reducedMotion || !pwpInViewRef.current || document.hidden) {
        if (rafId) {
          window.cancelAnimationFrame(rafId);
          rafId = 0;
        }
        draw(pwpTimeRef.current);
        return;
      }
      if (!rafId) {
        startMs = performance.now() - (pwpTimeRef.current - 1.2) * 1000;
        rafId = window.requestAnimationFrame(tick);
      }
    };

    let io: IntersectionObserver | null = null;
    if ('IntersectionObserver' in window && pwpSectionRef.current) {
      io = new IntersectionObserver(
        (entries) => {
          pwpInViewRef.current = entries[0]?.isIntersecting ?? true;
          ensureLoop();
        },
        { threshold: 0.05 },
      );
      io.observe(pwpSectionRef.current);
    }

    const onVisibility = () => ensureLoop();
    const onResize = () => draw(pwpTimeRef.current);
    document.addEventListener('visibilitychange', onVisibility);
    window.addEventListener('resize', onResize, { passive: true });
    ensureLoop();

    return () => {
      if (rafId) window.cancelAnimationFrame(rafId);
      io?.disconnect();
      document.removeEventListener('visibilitychange', onVisibility);
      window.removeEventListener('resize', onResize);
    };
  }, [isDark, pwpMode, reducedMotion, transport.pwp.boundaryLabel, transport.pwp.exitLabel]);

  useEffect(() => {
    const canvas = prismCanvasRef.current;
    if (!canvas) return;

    let rafId = 0;
    let startMs = 0;
    const effectivelyPaused = prismPaused || reducedMotion;

    const draw = (simSeconds: number, nowMs: number) => {
      const { rippleFinished, readout } = renderPrismCanvas(canvas, {
        mode: prismMode,
        dark: isDark,
        simSeconds,
        nowMs,
        reducedMotion,
        pointerActive: pointerRef.current.active,
        ptrX: pointerRef.current.x,
        ptrY: pointerRef.current.y,
        rippleActive: rippleRef.current.active,
        rippleX: rippleRef.current.x,
        rippleY: rippleRef.current.y,
        rippleStartMs: rippleRef.current.startMs,
      });
      if (rippleFinished) {
        rippleRef.current.active = false;
      }
      if (prismReadoutRef.current) {
        prismReadoutRef.current.textContent = readout;
      }
    };

    const tick = (nowMs: number) => {
      const idleStopped = prismMode === 'idle' && !rippleRef.current.active;
      if (effectivelyPaused || !prismInViewRef.current || document.hidden || idleStopped) {
        rafId = 0;
        draw(prismTimeRef.current, nowMs);
        return;
      }
      if (!startMs) startMs = nowMs - (prismTimeRef.current - 0.85) * 1000;
      const elapsed = (nowMs - startMs) / 1000 + 0.85;
      prismTimeRef.current = elapsed;
      draw(elapsed, nowMs);
      rafId = window.requestAnimationFrame(tick);
    };

    const ensureLoop = () => {
      const idleStopped = prismMode === 'idle' && !rippleRef.current.active;
      if (effectivelyPaused || !prismInViewRef.current || document.hidden || idleStopped) {
        if (rafId) {
          window.cancelAnimationFrame(rafId);
          rafId = 0;
        }
        draw(prismTimeRef.current, performance.now());
        return;
      }
      if (!rafId) {
        startMs = performance.now() - (prismTimeRef.current - 0.85) * 1000;
        rafId = window.requestAnimationFrame(tick);
      }
    };

    const onRippleTrigger = () => ensureLoop();
    const chamber = prismChamberRef.current;
    chamber?.addEventListener('pt-prism-wake', onRippleTrigger);

    let io: IntersectionObserver | null = null;
    if ('IntersectionObserver' in window && chamber) {
      io = new IntersectionObserver(
        (entries) => {
          prismInViewRef.current = entries[0]?.isIntersecting ?? true;
          ensureLoop();
        },
        { threshold: 0.05 },
      );
      io.observe(chamber);
    }

    const onVisibility = () => ensureLoop();
    const onResize = () => draw(prismTimeRef.current, performance.now());
    document.addEventListener('visibilitychange', onVisibility);
    window.addEventListener('resize', onResize, { passive: true });
    ensureLoop();

    return () => {
      if (rafId) window.cancelAnimationFrame(rafId);
      io?.disconnect();
      chamber?.removeEventListener('pt-prism-wake', onRippleTrigger);
      document.removeEventListener('visibilitychange', onVisibility);
      window.removeEventListener('resize', onResize);
    };
  }, [isDark, prismMode, prismPaused, reducedMotion]);

  const triggerRipple = (nx: number, ny: number) => {
    if (prismPaused || reducedMotion) return;
    rippleRef.current = {
      active: true,
      x: Math.max(0, Math.min(1, nx)),
      y: Math.max(0, Math.min(1, ny)),
      startMs: performance.now(),
    };
    prismChamberRef.current?.dispatchEvent(new Event('pt-prism-wake'));
  };

  const handlePrismCanvasClick = (e: React.MouseEvent<HTMLCanvasElement>) => {
    const r = e.currentTarget.getBoundingClientRect();
    const nx = r.width ? (e.clientX - r.left) / r.width : 0.5;
    const ny = r.height ? (e.clientY - r.top) / r.height : 0.5;
    triggerRipple(nx, ny);
  };

  const handlePrismKeyDown = (e: React.KeyboardEvent<HTMLCanvasElement>) => {
    if (e.key === 'Enter' || e.key === ' ') {
      e.preventDefault();
      triggerRipple(0.5, 0.5);
    }
  };

  const handleChamberPointerMove = (e: React.PointerEvent<HTMLDivElement>) => {
    const r = e.currentTarget.getBoundingClientRect();
    if (!r.width || !r.height) return;
    const px = Math.max(0, Math.min(1, (e.clientX - r.left) / r.width));
    const py = Math.max(0, Math.min(1, (e.clientY - r.top) / r.height));
    pointerRef.current = { active: true, x: px, y: py };
    if (prismPaused || reducedMotion || prismMode === 'idle') {
      if (prismCanvasRef.current) {
        renderPrismCanvas(prismCanvasRef.current, {
          mode: prismMode,
          dark: isDark,
          simSeconds: prismTimeRef.current,
          nowMs: performance.now(),
          reducedMotion,
          pointerActive: true,
          ptrX: px,
          ptrY: py,
          rippleActive: false,
          rippleX: 0.5,
          rippleY: 0.5,
          rippleStartMs: 0,
        });
      }
    }
  };

  const handleChamberPointerLeave = () => {
    pointerRef.current = { active: false, x: 0.5, y: 0.5 };
    if (prismPaused || reducedMotion || prismMode === 'idle') {
      if (prismCanvasRef.current) {
        renderPrismCanvas(prismCanvasRef.current, {
          mode: prismMode,
          dark: isDark,
          simSeconds: prismTimeRef.current,
          nowMs: performance.now(),
          reducedMotion,
          pointerActive: false,
          ptrX: 0.5,
          ptrY: 0.5,
          rippleActive: false,
          rippleX: 0.5,
          rippleY: 0.5,
          rippleStartMs: 0,
        });
      }
    }
  };

  const prismStatusLabel =
    prismMode === 'connected'
      ? transport.prism.statusConnected
      : prismMode === 'connecting'
        ? transport.prism.statusConnecting
        : transport.prism.statusIdle;

  const prismProfileLabel =
    prismMode === 'connected'
      ? 'Phantom-TLS'
      : prismMode === 'connecting'
        ? 'Hydra-16 / PWP-5'
        : 'Smart PAC Ready';

  return (
    <section
      className="band band-transport"
      id="transport"
      aria-labelledby="transport-heading"
    >
      <div className="container">
        <div className="section-head">
          <h2 id="transport-heading">
            {transport.sectionTitle.replace(/PWP-5/g, 'PWP\u20115')}
          </h2>
          <p className="section-sub">{transport.sectionLead}</p>
        </div>

        <div className="grid-12 transport-bench-grid">
          <div className="col-7 pwp-panel" ref={pwpSectionRef}>
            <div className="panel-head-copy">
              <h3>{transport.pwp.title}</h3>
              <p>{transport.pwp.description}</p>
            </div>

            <div className="pwp-viz" id="pwp-viz" data-mode={pwpMode}>
              <div className="pwp-viz-head">
                <div
                  className="pwp-viz-tabs"
                  role="tablist"
                  aria-label={a11y.pwpTabsLabel}
                  onKeyDown={(e) => {
                    if (e.key === 'ArrowRight' || e.key === 'ArrowLeft') {
                      e.preventDefault();
                      setPwpMode((prev) => (prev === 'phantom' ? 'hydra' : 'phantom'));
                    }
                  }}
                >
                  <button
                    type="button"
                    className="pwp-viz-btn"
                    role="tab"
                    id="pwp-mode-phantom"
                    aria-selected={pwpMode === 'phantom'}
                    onClick={() => setPwpMode('phantom')}
                  >
                    {transport.pwp.tabPhantom}
                  </button>
                  <button
                    type="button"
                    className="pwp-viz-btn"
                    role="tab"
                    id="pwp-mode-hydra"
                    aria-selected={pwpMode === 'hydra'}
                    onClick={() => setPwpMode('hydra')}
                  >
                    {transport.pwp.tabHydra}
                  </button>
                </div>
                <span className="pwp-viz-spec mono" id="pwp-viz-spec">
                  {pwpMode === 'hydra' ? transport.pwp.specHydra : transport.pwp.specPhantom}
                </span>
              </div>
              <div className="pwp-viz-stage">
                <canvas
                  ref={pwpCanvasRef}
                  id="pwp-viz-canvas"
                  width={580}
                  height={104}
                  aria-label={a11y.pwpCanvasLabel}
                />
              </div>
            </div>

            <ul className="detail-list">
              {transport.pwp.bullets.map((bullet) => (
                <li key={bullet}>{bullet}</li>
              ))}
            </ul>
          </div>

          <aside className="col-5 prism-bench" aria-label={a11y.prismBenchLabel}>
            <div
              className={`instrument-card${prismPaused || reducedMotion ? ' is-paused' : ''}`}
              id="prism-card"
              data-state={prismMode}
            >
              <div className="prism-top-copy">
                <h3>{transport.prism.title}</h3>
                <p className="mono prism-subtitle">{transport.prism.subtitle}</p>
              </div>

              <div className="instrument-head">
                <div className="instrument-status">
                  <span className="state-dot" aria-hidden="true" />
                  <span className="state-text" id="prism-status-text">
                    {prismStatusLabel}
                  </span>
                </div>
                <div className="instrument-head-right">
                  <span className="mono engine-tag" id="prism-engine-profile">
                    {prismProfileLabel}
                  </span>
                  <button
                    type="button"
                    className="pause-btn"
                    id="prism-pause"
                    aria-pressed={prismPaused || reducedMotion}
                    aria-label={
                      prismPaused || reducedMotion ? a11y.prismPlayLabel : a11y.prismPauseLabel
                    }
                    onClick={onTogglePrismPause}
                  >
                    {prismPaused || reducedMotion ? transport.prism.play : transport.prism.pause}
                  </button>
                </div>
              </div>

              <div
                className="prism-chamber"
                id="prism-chamber"
                ref={prismChamberRef}
                onPointerMove={handleChamberPointerMove}
                onPointerLeave={handleChamberPointerLeave}
              >
                <canvas
                  ref={prismCanvasRef}
                  id="prism-canvas"
                  width={405}
                  height={182}
                  tabIndex={0}
                  aria-label={a11y.prismCanvasLabel}
                  onClick={handlePrismCanvasClick}
                  onKeyDown={handlePrismKeyDown}
                />
                <span className="chamber-label mono">45×13 / 2×2 AA</span>
                <span className="chamber-hint mono">{transport.prism.hint}</span>
                <span className="chamber-tilt mono" ref={prismReadoutRef}>
                  t=0.85s · Δ(+0.00, +0.00)
                </span>
              </div>

              <div
                className="state-switcher"
                id="state-switcher"
                role="group"
                aria-label={a11y.prismStatesLabel}
              >
                <button
                  type="button"
                  className="state-btn"
                  aria-pressed={prismMode === 'connected'}
                  onClick={() => setPrismMode('connected')}
                >
                  {transport.prism.stateConnected}
                </button>
                <button
                  type="button"
                  className="state-btn"
                  aria-pressed={prismMode === 'connecting'}
                  onClick={() => setPrismMode('connecting')}
                >
                  {transport.prism.stateConnecting}
                </button>
                <button
                  type="button"
                  className="state-btn"
                  aria-pressed={prismMode === 'idle'}
                  onClick={() => setPrismMode('idle')}
                >
                  {transport.prism.stateIdle}
                </button>
              </div>

              <div className="instrument-meta mono">
                <span>PAC :17890</span>
                <span className="ok-ink">SOCKS5 :17891</span>
              </div>
            </div>
          </aside>
        </div>

        <div className="arch-cards-grid">
          {transport.cards.map((card) => (
            <article key={card.id} className="arch-card">
              <div className="arch-card-head">
                <h3>{card.title}</h3>
              </div>
              <p>{card.body}</p>
              <span className="arch-meta mono">{card.meta}</span>
            </article>
          ))}
        </div>
      </div>
    </section>
  );
}
