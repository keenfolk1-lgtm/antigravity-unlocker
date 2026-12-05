import { Activity, Globe, Home, Settings } from "lucide-react";
import { PixelLogo } from "./PixelLogo";

export type PageId = "home" | "diag" | "domains" | "settings";

interface SidebarNavProps {
  activePage: PageId;
  onSelect: (page: PageId) => void;
  engineState: "disconnected" | "connecting" | "connected";
  darkActive: boolean;
  onToggleDark: () => void;
}

const NAV_ITEMS: { id: PageId; label: string; icon: typeof Home }[] = [
  { id: "home", label: "Главная", icon: Home },
  { id: "diag", label: "Диагностика", icon: Activity },
  { id: "domains", label: "Домены", icon: Globe },
  { id: "settings", label: "Настройки", icon: Settings },
];

export function SidebarNav({
  activePage,
  onSelect,
  engineState,
  darkActive,
  onToggleDark,
}: SidebarNavProps) {
  return (
    <aside className="sidebar">
      <div>
        <div className="brand">
          <PixelLogo state={engineState} size={42} />
          <div>
            <div className="brand-title">PixelTunnel</div>
            <div className="brand-sub">v4.0 · AI и IDE</div>
          </div>
        </div>

        <nav className="nav-list" aria-label="Разделы">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const current = activePage === item.id;
            return (
              <button
                key={item.id}
                type="button"
                className="nav-btn"
                aria-current={current ? "page" : undefined}
                onClick={() => onSelect(item.id)}
              >
                <Icon size={16} aria-hidden="true" />
                <span>{item.label}</span>
              </button>
            );
          })}
        </nav>
      </div>

      <div className="sidebar-controls">
        <button
          type="button"
          className={`side-toggle ${darkActive ? "is-on" : ""}`}
          role="switch"
          aria-checked={darkActive}
          onClick={onToggleDark}
        >
          <span className="side-toggle-left">
            {darkActive ? (
              <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" aria-hidden="true">
                <path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z" />
              </svg>
            ) : (
              <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" aria-hidden="true">
                <circle cx="12" cy="12" r="4" />
                <line x1="12" y1="2" x2="12" y2="4" />
                <line x1="12" y1="20" x2="12" y2="22" />
                <line x1="4.93" y1="4.93" x2="6.34" y2="6.34" />
                <line x1="17.66" y1="17.66" x2="19.07" y2="19.07" />
                <line x1="2" y1="12" x2="4" y2="12" />
                <line x1="20" y1="12" x2="22" y2="12" />
                <line x1="6.34" y1="17.66" x2="4.93" y2="19.07" />
                <line x1="19.07" y1="4.93" x2="17.66" y2="6.34" />
              </svg>
            )}
            <span>{darkActive ? "Тёмная тема" : "Светлая тема"}</span>
          </span>
          <span className="mini-dot" aria-hidden="true" />
        </button>

        <div className="ver-caption">PixelTunnel v4.0</div>
      </div>
    </aside>
  );
}
