import { useEffect, useMemo, useRef, useState } from 'react';
import { X } from 'lucide-react';
import {
  interpolateTemplate,
  PAC_CONFIG,
  type SiteContent,
} from '../data/content';
import { evaluateSmartPAC, looksLikeHostQuery } from '../lib/pacEngine';

export interface CommandItem {
  id: string;
  group: string;
  title: string;
  sub: string;
  badge: string;
  route?: 'proxy' | 'direct';
  keywords: string;
  run: () => void;
}

export interface CommandPaletteProps {
  content: SiteContent;
  isOpen: boolean;
  onClose: () => void;
  onEvaluatePacHost: (host: string) => void;
  items: CommandItem[];
}

function fuzzyMatchScore(query: string, haystack: string): number {
  const q = query.trim().toLowerCase();
  if (!q) return 1;
  const text = haystack.toLowerCase();
  const idx = text.indexOf(q);
  if (idx >= 0) return 100 - idx * 0.2;
  let qi = 0;
  let score = 0;
  for (let i = 0; i < text.length && qi < q.length; i++) {
    if (text[i] === q[qi]) {
      score += 2;
      qi++;
    }
  }
  return qi === q.length ? score : 0;
}

export function CommandPalette({
  content,
  isOpen,
  onClose,
  onEvaluatePacHost,
  items,
}: CommandPaletteProps) {
  const [query, setQuery] = useState('');
  const [activeIdx, setActiveIdx] = useState(0);
  const inputRef = useRef<HTMLInputElement | null>(null);
  const returnFocusRef = useRef<HTMLElement | null>(null);

  const { commandPalette: cp, routing, a11y } = content;

  useEffect(() => {
    if (isOpen) {
      returnFocusRef.current = document.activeElement as HTMLElement | null;
      setQuery('');
      setActiveIdx(0);
      const id = window.requestAnimationFrame(() => {
        inputRef.current?.focus();
      });
      return () => window.cancelAnimationFrame(id);
    } else if (returnFocusRef.current) {
      returnFocusRef.current.focus({ preventScroll: true });
      returnFocusRef.current = null;
    }
  }, [isOpen]);

  // Capture-phase Escape listener guarantees reliable closing across all browsers
  useEffect(() => {
    if (!isOpen) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.preventDefault();
        e.stopPropagation();
        onClose();
      }
    };
    window.addEventListener('keydown', onKeyDown, true);
    return () => window.removeEventListener('keydown', onKeyDown, true);
  }, [isOpen, onClose]);

  const presetItems = useMemo<CommandItem[]>(() => {
    return PAC_CONFIG.presetChips.map((chip) => {
      const res = evaluateSmartPAC(chip.host);
      return {
        id: `preset-${chip.host}`,
        group: cp.groups.presets,
        title: chip.host,
        sub: interpolateTemplate(cp.pacSubTemplate, { step: String(res.step) }),
        badge: res.action === 'proxy' ? 'PROXY' : 'DIRECT',
        route: res.action,
        keywords: `pac domain ${chip.host} ${res.action}`,
        run: () => onEvaluatePacHost(chip.host),
      };
    });
  }, [cp.groups.presets, cp.pacSubTemplate, onEvaluatePacHost]);

  const results = useMemo<CommandItem[]>(() => {
    const out: CommandItem[] = [];
    const qTrim = query.trim();

    if (looksLikeHostQuery(qTrim)) {
      const pacRes = evaluateSmartPAC(qTrim);
      out.push({
        id: 'live-pac-eval',
        group: cp.groups.pac,
        title: pacRes.host,
        sub: interpolateTemplate(routing.reasons[pacRes.reasonKey], { rule: pacRes.rule }),
        badge: pacRes.action === 'proxy' ? 'PROXY / PWP-5' : 'DIRECT',
        route: pacRes.action,
        keywords: qTrim,
        run: () => onEvaluatePacHost(qTrim),
      });
    }

    const pool = qTrim ? [...items, ...presetItems] : items;
    const matched = pool
      .map((item) => ({
        item,
        score: qTrim
          ? fuzzyMatchScore(qTrim, `${item.title} ${item.sub} ${item.keywords}`)
          : 1,
      }))
      .filter((entry) => entry.score > 0);

    if (qTrim) {
      matched.sort((a, b) => b.score - a.score);
    }

    for (const entry of matched) {
      out.push(entry.item);
    }

    return out;
  }, [cp.groups.pac, items, onEvaluatePacHost, presetItems, query, routing.reasons]);

  useEffect(() => {
    setActiveIdx(0);
  }, [query]);

  if (!isOpen) return null;

  const executeItem = (item: CommandItem | undefined) => {
    if (!item) return;
    onClose();
    item.run();
  };

  const handleInputKeyDown = (e: React.KeyboardEvent<HTMLInputElement>) => {
    if (e.key === 'Escape') {
      e.preventDefault();
      onClose();
      return;
    }
    if (!results.length) return;
    if (e.key === 'ArrowDown') {
      e.preventDefault();
      setActiveIdx((prev) => (prev + 1) % results.length);
    } else if (e.key === 'ArrowUp') {
      e.preventDefault();
      setActiveIdx((prev) => (prev - 1 + results.length) % results.length);
    } else if (e.key === 'Enter') {
      e.preventDefault();
      executeItem(results[activeIdx]);
    }
  };

  let lastGroup = '';

  return (
    <div
      className="modal-backdrop"
      id="cmd-palette-backdrop"
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div
        id="cmd-palette"
        className="instrument-dialog cmdk-dialog"
        role="dialog"
        aria-modal="true"
        aria-labelledby="cmdk-title"
      >
        <h2 id="cmdk-title" className="visually-hidden">
          {cp.dialogTitle}
        </h2>
        <div className="cmdk-search-row">
          <span className="cmdk-prompt mono" aria-hidden="true">
            &gt;
          </span>
          <input
            ref={inputRef}
            id="cmdk-input"
            type="text"
            role="combobox"
            aria-expanded="true"
            aria-controls="cmdk-list"
            aria-autocomplete="list"
            aria-activedescendant={results[activeIdx] ? `cmdk-opt-${activeIdx}` : undefined}
            spellCheck={false}
            autoComplete="off"
            autoCapitalize="off"
            value={query}
            placeholder={cp.placeholder}
            onChange={(e) => setQuery(e.target.value)}
            onKeyDown={handleInputKeyDown}
          />
          <button
            type="button"
            className="dialog-close-btn"
            id="cmdk-close"
            aria-label={a11y.closeDialogLabel}
            onClick={onClose}
          >
            <X size={16} strokeWidth={2} aria-hidden="true" />
          </button>
        </div>

        <div
          className="cmdk-list"
          id="cmdk-list"
          role="listbox"
          aria-label={a11y.cmdkResultsLabel}
        >
          {results.length === 0 ? (
            <div className="cmdk-empty">{cp.empty}</div>
          ) : (
            results.map((item, idx) => {
              const showGroup = item.group !== lastGroup;
              lastGroup = item.group;
              const isActive = idx === activeIdx;
              return (
                <div key={item.id}>
                  {showGroup ? <div className="cmdk-group-label">{item.group}</div> : null}
                  <button
                    type="button"
                    id={`cmdk-opt-${idx}`}
                    role="option"
                    aria-selected={isActive}
                    className={`cmdk-item${isActive ? ' is-active' : ''}`}
                    onPointerEnter={() => setActiveIdx(idx)}
                    onClick={() => executeItem(item)}
                  >
                    <span className="cmdk-item-main">
                      <span className="cmdk-item-title">{item.title}</span>
                      <span className="cmdk-item-sub">{item.sub}</span>
                    </span>
                    <span className="cmdk-badge mono" data-route={item.route}>
                      {item.badge}
                    </span>
                  </button>
                </div>
              );
            })
          )}
        </div>

        <div className="cmdk-foot mono">
          <span>{cp.footNav}</span>
          <span className="cmdk-foot-pac">{cp.footPac}</span>
        </div>
      </div>
    </div>
  );
}
