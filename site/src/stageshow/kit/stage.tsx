import React, { useEffect, useLayoutEffect, useRef, useState } from 'react';
import './stageshow.css';

export type LayoutMode = 'wide' | 'compact';

export interface Rect {
  x: number;
  y: number;
  width: number;
  height: number;
}

export interface CompactConfig {
  below: number;
  width: number;
  height: number;
}

export interface CursorPoint {
  x: number;
  y: number;
}

export type CursorTarget =
  | string
  | { at: string; x?: number; y?: number }
  | CursorPoint;

export interface CursorConfig {
  at: CursorPoint | { wide: CursorPoint; compact: CursorPoint };
  ripple?: boolean;
  still?: boolean;
}

export interface Act<S> {
  readonly layout: LayoutMode;
  set: (patch: Partial<S>) => void;
  put: (next: S) => void;
  snap: (patch: Partial<S>) => void;
  wait: (ms: number) => Promise<void>;
  rect: (target: string) => Rect | null;
  move: (target: CursorTarget, opts?: { duration?: number }) => Promise<void>;
  click: (target?: CursorTarget, opts?: { hold?: number }) => Promise<void>;
  place: (point: CursorPoint) => void;
}

export interface StageProps<S extends Record<string, unknown>> {
  width: number;
  height: number;
  compact?: CompactConfig;
  theme: 'dark' | 'light';
  className?: string;
  tokens?: Record<string, string>;
  initial: S;
  poster: S;
  play?: 'loop' | 'once';
  fill?: boolean;
  cursor?: CursorConfig;
  script?: (act: Act<S>) => Promise<void>;
  ariaLabel?: string;
  children: (state: S, rect: (name: string) => Rect | null, layout: LayoutMode) => React.ReactNode;
}

interface CursorState {
  x: number;
  y: number;
  visible: boolean;
  pressed: boolean;
  kind: 'arrow' | 'pointer';
  rippleKey: number;
}

function easeHouse(t: number): number {
  // Smooth departure, clear travel, soft arrival (cubic-bezier-like)
  return t < 0.5
    ? 4 * t * t * t
    : 1 - Math.pow(-2 * t + 2, 3) / 2;
}

function resolveStartPoint(cursor: CursorConfig | undefined, layout: LayoutMode): CursorPoint {
  if (!cursor) return { x: 0, y: 0 };
  if ('wide' in cursor.at) {
    return layout === 'compact' ? cursor.at.compact : cursor.at.wide;
  }
  return cursor.at;
}

export function Stage<S extends Record<string, unknown>>({
  width,
  height,
  compact,
  theme,
  className,
  tokens,
  initial,
  poster,
  play = 'loop',
  fill = false,
  cursor,
  script,
  ariaLabel,
  children,
}: StageProps<S>): React.JSX.Element {
  const fitRef = useRef<HTMLDivElement | null>(null);
  const stageRef = useRef<HTMLDivElement | null>(null);

  const [containerWidth, setContainerWidth] = useState<number>(width);
  const [reducedMotion, setReducedMotion] = useState<boolean>(() => {
    if (typeof window === 'undefined' || !window.matchMedia) return false;
    return window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  });
  const [inView, setInView] = useState<boolean>(true);
  const [snapping, setSnapping] = useState<boolean>(false);

  const layout: LayoutMode = compact && containerWidth < compact.below ? 'compact' : 'wide';
  const designW = layout === 'compact' && compact ? compact.width : width;
  const designH = layout === 'compact' && compact ? compact.height : height;
  const maxScale = fill ? 1.32 : 1;
  const scale = containerWidth > 0 ? Math.min(maxScale, containerWidth / designW) : 1;

  const [scene, setScene] = useState<S>(() => (reducedMotion ? poster : initial));
  const [cursorState, setCursorState] = useState<CursorState>(() => {
    const pt = resolveStartPoint(cursor, layout);
    return {
      x: pt.x,
      y: pt.y,
      visible: Boolean(cursor) && !reducedMotion,
      pressed: false,
      kind: 'arrow',
      rippleKey: 0,
    };
  });

  const cursorPosRef = useRef<CursorPoint>(resolveStartPoint(cursor, layout));
  const layoutRef = useRef<LayoutMode>(layout);
  const scaleRef = useRef<number>(scale);
  layoutRef.current = layout;
  scaleRef.current = scale;

  // Watch prefers-reduced-motion
  useEffect(() => {
    if (typeof window === 'undefined' || !window.matchMedia) return;
    const mq = window.matchMedia('(prefers-reduced-motion: reduce)');
    const onChange = (e: MediaQueryListEvent) => setReducedMotion(e.matches);
    setReducedMotion(mq.matches);
    mq.addEventListener('change', onChange);
    return () => mq.removeEventListener('change', onChange);
  }, []);

  // Measure container width cleanly
  useLayoutEffect(() => {
    const el = fitRef.current;
    if (!el) return;
    const measure = () => {
      const w = el.clientWidth;
      if (w > 0) setContainerWidth(w);
    };
    measure();
    if (typeof ResizeObserver === 'undefined') return;
    const ro = new ResizeObserver(measure);
    ro.observe(el);
    return () => ro.disconnect();
  }, []);

  // Pause when scrolled offscreen
  useEffect(() => {
    const el = fitRef.current;
    if (!el || typeof IntersectionObserver === 'undefined') return;
    const io = new IntersectionObserver(
      (entries) => {
        const entry = entries[0];
        if (entry) setInView(entry.isIntersecting);
      },
      { threshold: 0.1 }
    );
    io.observe(el);
    return () => io.disconnect();
  }, []);

  const measureTarget = (name: string): Rect | null => {
    const stageEl = stageRef.current;
    if (!stageEl) return null;
    const targetEl = stageEl.querySelector<HTMLElement>(`[data-target="${name}"]`);
    if (!targetEl) return null;
    const stageBox = stageEl.getBoundingClientRect();
    const targetBox = targetEl.getBoundingClientRect();
    const s = scaleRef.current || 1;
    return {
      x: (targetBox.left - stageBox.left) / s,
      y: (targetBox.top - stageBox.top) / s,
      width: targetBox.width / s,
      height: targetBox.height / s,
    };
  };

  // Run script loop (or lock to poster under reduced motion)
  useEffect(() => {
    const stageEl = stageRef.current;
    const clearDomFlags = () => {
      if (!stageEl) return;
      stageEl.querySelectorAll('[data-hover]').forEach((n) => n.removeAttribute('data-hover'));
      stageEl.querySelectorAll('[data-pressed]').forEach((n) => n.removeAttribute('data-pressed'));
    };

    if (reducedMotion || !script) {
      clearDomFlags();
      setScene(poster);
      const pt = resolveStartPoint(cursor, layout);
      cursorPosRef.current = pt;
      setCursorState((c) => ({
        ...c,
        x: pt.x,
        y: pt.y,
        visible: Boolean(cursor?.still),
        pressed: false,
      }));
      return;
    }

    if (!inView) {
      return;
    }

    let cancelled = false;
    const timers = new Set<number>();
    const rafs = new Set<number>();

    const checkCancelled = () => {
      if (cancelled) throw new Error('SS_ABORT');
    };

    const wait = (ms: number) =>
      new Promise<void>((resolve, reject) => {
        if (cancelled) {
          reject(new Error('SS_ABORT'));
          return;
        }
        const id = window.setTimeout(() => {
          timers.delete(id);
          if (cancelled) reject(new Error('SS_ABORT'));
          else resolve();
        }, ms);
        timers.add(id);
      });

    const resolveTargetPoint = (target: CursorTarget): { point: CursorPoint; targetName?: string } => {
      if (typeof target === 'string') {
        const r = measureTarget(target);
        if (r) {
          return {
            point: { x: r.x + r.width * 0.78, y: r.y + r.height * 0.62 },
            targetName: target,
          };
        }
        return { point: cursorPosRef.current, targetName: target };
      }
      if ('at' in target) {
        const r = measureTarget(target.at);
        if (r) {
          return {
            point: {
              x: r.x + r.width * (target.x ?? 0.78),
              y: r.y + r.height * (target.y ?? 0.62),
            },
            targetName: target.at,
          };
        }
        return { point: cursorPosRef.current, targetName: target.at };
      }
      return { point: target };
    };

    const setHoverTarget = (name?: string) => {
      if (!stageEl) return;
      stageEl.querySelectorAll('[data-hover]').forEach((n) => n.removeAttribute('data-hover'));
      let kind: 'arrow' | 'pointer' = 'arrow';
      if (name) {
        const el = stageEl.querySelector<HTMLElement>(`[data-target="${name}"]`);
        if (el) {
          el.setAttribute('data-hover', 'true');
          if (el.getAttribute('data-cursor') === 'pointer') {
            kind = 'pointer';
          }
        }
      }
      setCursorState((c) => (c.kind === kind ? c : { ...c, kind }));
    };

    const move = async (target: CursorTarget, opts?: { duration?: number }) => {
      checkCancelled();
      const { point: to, targetName } = resolveTargetPoint(target);
      const from = { ...cursorPosRef.current };
      const dx = to.x - from.x;
      const dy = to.y - from.y;
      const dist = Math.hypot(dx, dy);
      const duration = opts?.duration ?? Math.max(360, Math.min(720, Math.round(dist * 2.1)));

      // Slight natural arc perpendicular to travel
      const arcLift = Math.min(22, dist * 0.11) * (dx >= 0 ? -1 : 1);

      await new Promise<void>((resolve, reject) => {
        const start = performance.now();
        const step = (now: number) => {
          if (cancelled) {
            reject(new Error('SS_ABORT'));
            return;
          }
          const raw = Math.min(1, (now - start) / duration);
          const p = easeHouse(raw);
          const arc = Math.sin(raw * Math.PI) * arcLift;
          const nx = from.x + dx * p;
          const ny = from.y + dy * p + arc;
          cursorPosRef.current = { x: nx, y: ny };
          setCursorState((c) => ({
            ...c,
            x: nx,
            y: ny,
            visible: true,
          }));
          if (raw > 0.78 && targetName) {
            setHoverTarget(targetName);
          }
          if (raw < 1) {
            const id = window.requestAnimationFrame(step);
            rafs.add(id);
          } else {
            setHoverTarget(targetName);
            resolve();
          }
        };
        const id = window.requestAnimationFrame(step);
        rafs.add(id);
      });
    };

    const click = async (target?: CursorTarget, opts?: { hold?: number }) => {
      checkCancelled();
      let targetName: string | undefined;
      if (target) {
        await move(target);
        if (typeof target === 'string') targetName = target;
        else if ('at' in target) targetName = target.at;
      }
      const el =
        targetName && stageEl
          ? stageEl.querySelector<HTMLElement>(`[data-target="${targetName}"]`)
          : null;
      if (el) el.setAttribute('data-pressed', 'true');
      setCursorState((c) => ({
        ...c,
        pressed: true,
        rippleKey: cursor?.ripple ? c.rippleKey + 1 : c.rippleKey,
      }));
      await wait(opts?.hold ?? 135);
      if (el) el.removeAttribute('data-pressed');
      setCursorState((c) => ({ ...c, pressed: false }));
      await wait(70);
    };

    const place = (pt: CursorPoint) => {
      if (cancelled) return;
      cursorPosRef.current = pt;
      setHoverTarget(undefined);
      setCursorState((c) => ({
        ...c,
        x: pt.x,
        y: pt.y,
        visible: Boolean(cursor),
        pressed: false,
      }));
    };

    const act: Act<S> = {
      get layout() {
        return layoutRef.current;
      },
      set: (patch) => {
        if (cancelled) return;
        setScene((prev) => ({ ...prev, ...patch }));
      },
      put: (next) => {
        if (cancelled) return;
        setScene(next);
      },
      snap: (patch) => {
        if (cancelled) return;
        setSnapping(true);
        setScene((prev) => ({ ...prev, ...patch }));
        const id = window.requestAnimationFrame(() => {
          if (!cancelled) setSnapping(false);
        });
        rafs.add(id);
      },
      wait,
      rect: measureTarget,
      move,
      click,
      place,
    };

    const startPt = resolveStartPoint(cursor, layout);
    cursorPosRef.current = startPt;
    setScene(initial);
    setCursorState({
      x: startPt.x,
      y: startPt.y,
      visible: Boolean(cursor),
      pressed: false,
      kind: 'arrow',
      rippleKey: 0,
    });

    const run = async () => {
      try {
        await wait(60);
        if (play === 'loop') {
          while (!cancelled) {
            await script(act);
            await wait(80);
          }
        } else {
          await script(act);
        }
      } catch (err) {
        if (err instanceof Error && err.message === 'SS_ABORT') return;
      }
    };

    void run();

    return () => {
      cancelled = true;
      clearDomFlags();
      timers.forEach((id) => window.clearTimeout(id));
      rafs.forEach((id) => window.cancelAnimationFrame(id));
    };
    // Intentionally reset animation cleanly when layout, reducedMotion, or visibility toggles
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [layout, reducedMotion, inView, play]);

  const stageStyle: React.CSSProperties = {
    width: designW,
    height: designH,
    transform: scale !== 1 ? `scale(${scale})` : undefined,
    ...(tokens as React.CSSProperties),
  };

  return (
    <div
      ref={fitRef}
      className={className ? `ss-fit ${className}` : 'ss-fit'}
      style={{ height: Math.round(designH * scale) }}
      role="img"
      aria-label={ariaLabel}
    >
      <div
        ref={stageRef}
        className="ss-stage"
        data-theme={theme}
        data-layout={layout}
        data-snap={snapping ? 'true' : undefined}
        style={stageStyle}
      >
        {children(scene, measureTarget, layout)}

        {cursor && cursorState.visible && (
          <div
            className="ss-cursor"
            data-pressed={cursorState.pressed ? 'true' : 'false'}
            style={{
              transform: `translate3d(${cursorState.x}px, ${cursorState.y}px, 0)`,
            }}
            aria-hidden="true"
          >
            {cursor.ripple && cursorState.rippleKey > 0 && (
              <span
                key={cursorState.rippleKey}
                className="ss-cursor__ripple"
                data-go="true"
              />
            )}
            <svg
              className="ss-cursor__glyph"
              width="20"
              height="22"
              viewBox="0 0 20 22"
              fill="none"
            >
              <path
                d="M3.2 2.2L3.2 17.6L7.2 13.7L10.3 19.6L12.7 18.4L9.7 12.6L15.4 12.6L3.2 2.2Z"
                fill="#111111"
                stroke="#FFFFFF"
                strokeWidth="1.5"
                strokeLinejoin="round"
              />
            </svg>
          </div>
        )}
      </div>
    </div>
  );
}
