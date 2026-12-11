import React from 'react';
import { Minus, X } from 'lucide-react';

/* ---------------- Window ---------------- */

export interface WindowProps {
  chrome?: 'ide' | 'win32' | 'card';
  title?: React.ReactNode;
  lead?: React.ReactNode;
  toolbar?: React.ReactNode;
  sidebar?: React.ReactNode;
  sidebarWidth?: number;
  compactBar?: boolean;
  receded?: boolean;
  className?: string;
  style?: React.CSSProperties;
  children?: React.ReactNode;
}

export function Window({
  chrome = 'ide',
  title,
  lead,
  toolbar,
  sidebar,
  sidebarWidth = 112,
  compactBar = false,
  receded = false,
  className,
  style,
  children,
}: WindowProps): React.JSX.Element {
  return (
    <div
      className={className ? `ss-window ${className}` : 'ss-window'}
      data-receded={receded ? 'true' : undefined}
      style={style}
    >
      {chrome !== 'card' && (
        <div
          className={
            compactBar ? 'ss-window__bar ss-window__bar--compact' : 'ss-window__bar'
          }
        >
          <div className="ss-window__left">
            {chrome === 'ide' && (
              <div className="ss-window__lights" aria-hidden="true">
                <span className="ss-window__light" />
                <span className="ss-window__light" />
                <span className="ss-window__light" />
              </div>
            )}
            {lead}
            {title && <div className="ss-window__title">{title}</div>}
          </div>

          <div className="ss-window__left">
            {toolbar}
            {chrome === 'win32' && (
              <div className="ss-window__win32" aria-hidden="true">
                <span className="ss-window__win32-btn">
                  <Minus size={10} strokeWidth={2} />
                </span>
                <span className="ss-window__win32-btn">
                  <X size={10} strokeWidth={2} />
                </span>
              </div>
            )}
          </div>
        </div>
      )}

      <div className="ss-window__body">
        {sidebar && (
          <div className="ss-window__sidebar" style={{ width: sidebarWidth }}>
            {sidebar}
          </div>
        )}
        <div className="ss-window__main">{children}</div>
      </div>
    </div>
  );
}

/* ---------------- Bar ---------------- */

export function Bar({
  w = 64,
  h = 6,
  tone = 2,
  className,
  style,
}: {
  w?: number | string;
  h?: number;
  tone?: 1 | 2 | 3 | 4 | 5;
  className?: string;
  style?: React.CSSProperties;
}): React.JSX.Element {
  return (
    <span
      className={className ? `ss-bar ${className}` : 'ss-bar'}
      data-tone={tone}
      style={{
        width: typeof w === 'number' ? `${w}px` : w,
        height: `${h}px`,
        ...style,
      }}
      aria-hidden="true"
    />
  );
}

/* ---------------- Text ---------------- */

export function Text({
  wrap = false,
  className,
  style,
  children,
}: {
  wrap?: boolean;
  className?: string;
  style?: React.CSSProperties;
  children: React.ReactNode;
}): React.JSX.Element {
  return (
    <span
      className={className ? `ss-text ${className}` : 'ss-text'}
      data-wrap={wrap ? 'true' : undefined}
      style={style}
    >
      {children}
    </span>
  );
}

/* ---------------- Badge ---------------- */

export type BadgeTone = 'neutral' | 'accent' | 'success' | 'danger' | 'warning';

export function Badge({
  tone = 'neutral',
  dot = false,
  icon,
  className,
  target,
  children,
}: {
  tone?: BadgeTone;
  dot?: boolean;
  icon?: React.ReactNode;
  className?: string;
  target?: string;
  children: React.ReactNode;
}): React.JSX.Element {
  return (
    <span
      className={className ? `ss-badge ${className}` : 'ss-badge'}
      data-tone={tone}
      data-target={target}
    >
      {icon ? icon : dot ? <span className="ss-badge__dot" aria-hidden="true" /> : null}
      {children}
    </span>
  );
}

/* ---------------- Button ---------------- */

export function Button({
  variant = 'secondary',
  size = 'md',
  icon,
  target,
  className,
  style,
  children,
}: {
  variant?: 'primary' | 'secondary';
  size?: 'sm' | 'md';
  icon?: React.ReactNode;
  target?: string;
  className?: string;
  style?: React.CSSProperties;
  children: React.ReactNode;
}): React.JSX.Element {
  return (
    <div
      className={className ? `ss-btn ${className}` : 'ss-btn'}
      data-variant={variant}
      data-size={size}
      data-target={target}
      data-cursor="pointer"
      style={style}
    >
      {icon}
      {children}
    </div>
  );
}

/* ---------------- Roll ---------------- */

export function Roll({
  items,
  active,
  className,
}: {
  items: ReadonlyArray<React.ReactNode>;
  active: number;
  className?: string;
}): React.JSX.Element {
  return (
    <span className={className ? `ss-roll ${className}` : 'ss-roll'}>
      {items.map((item, i) => {
        const state = i === active ? 'active' : i < active ? 'prev' : 'next';
        return (
          <span key={i} className="ss-roll__item" data-state={state} aria-hidden={i !== active}>
            {item}
          </span>
        );
      })}
    </span>
  );
}

/* ---------------- States ---------------- */

export function States({
  active,
  panes,
  className,
}: {
  active: number;
  panes: ReadonlyArray<React.ReactNode>;
  className?: string;
}): React.JSX.Element {
  return (
    <span className={className ? `ss-states ${className}` : 'ss-states'}>
      {panes.map((pane, i) => (
        <span
          key={i}
          className="ss-states__pane"
          data-active={i === active ? 'true' : 'false'}
          aria-hidden={i !== active}
        >
          {pane}
        </span>
      ))}
    </span>
  );
}

/* ---------------- Collapse ---------------- */

export function Collapse({
  open,
  className,
  children,
}: {
  open: boolean;
  className?: string;
  children: React.ReactNode;
}): React.JSX.Element {
  return (
    <div
      className={className ? `ss-collapse ${className}` : 'ss-collapse'}
      data-open={open ? 'true' : 'false'}
      aria-hidden={!open}
    >
      <div className="ss-collapse__inner">{children}</div>
    </div>
  );
}

/* ---------------- Spinner ---------------- */

export function Spinner({ className }: { className?: string }): React.JSX.Element {
  return (
    <svg
      className={className ? `ss-spinner ${className}` : 'ss-spinner'}
      viewBox="0 0 16 16"
      fill="none"
      aria-hidden="true"
    >
      <circle
        cx="8"
        cy="8"
        r="5.5"
        stroke="currentColor"
        strokeOpacity="0.24"
        strokeWidth="2"
      />
      <path
        d="M8 2.5A5.5 5.5 0 0 1 13.5 8"
        stroke="currentColor"
        strokeWidth="2"
        strokeLinecap="round"
      />
    </svg>
  );
}

/* ---------------- Stream (word-by-word without reflow) ---------------- */

export function Stream({
  lines,
  visibleWords,
  className,
}: {
  lines: ReadonlyArray<{ num: number; tokens: ReadonlyArray<{ text: string; kind?: 'kw' | 'fn' | 'str' | 'num' | 'dim' }> }>;
  visibleWords: number;
  className?: string;
}): React.JSX.Element {
  let cursor = 0;
  return (
    <div className={className}>
      {lines.map((line) => (
        <div key={line.num} className="ss-code-line">
          <span className="ss-code-num">{line.num}</span>
          <span className="ss-code-text">
            {line.tokens.map((tok, idx) => {
              const shown = cursor < visibleWords;
              cursor += 1;
              return (
                <span
                  key={idx}
                  className={tok.kind ? `ss-tok-${tok.kind}` : undefined}
                  style={{
                    opacity: shown ? 1 : 0,
                    transition: 'opacity 140ms ease',
                  }}
                >
                  {tok.text}
                </span>
              );
            })}
          </span>
        </div>
      ))}
    </div>
  );
}
