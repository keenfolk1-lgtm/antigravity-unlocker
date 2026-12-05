import { Component, type ErrorInfo, type ReactNode, useCallback, useEffect, useRef, useState } from "react";
import { GarlandBanner } from "./components/GarlandBanner";
import { SidebarNav, type PageId } from "./components/SidebarNav";
import { notifyThemeChange } from "./lib/asciiEngines";
import {
  bridge,
  type CausalReport,
  type DomainsDTO,
  type LegacyMigrationPreview,
  type PublicConfigDTO,
  type SettingsPatch,
  type StatusDTO,
} from "./lib/bridge";
import { DiagnosticsView } from "./views/DiagnosticsView";
import { DomainsView } from "./views/DomainsView";
import { HomeView } from "./views/HomeView";
import { SettingsView } from "./views/SettingsView";

class ViewErrorBoundary extends Component<
  { resetKey: string; children: ReactNode },
  { error: Error | null }
> {
  state: { error: Error | null } = { error: null };

  static getDerivedStateFromError(error: Error) {
    return { error };
  }

  componentDidUpdate(prevProps: { resetKey: string }) {
    if (prevProps.resetKey !== this.props.resetKey && this.state.error) {
      this.setState({ error: null });
    }
  }

  componentDidCatch(_err: Error, _info: ErrorInfo) {}

  render() {
    if (this.state.error) {
      return (
        <div className="view-stack">
          <div className="card">
            <div className="card-title">Ошибка отображения экрана</div>
            <div className="notice-box" data-tone="bad" style={{ marginBottom: 10 }}>
              {this.state.error.message}
            </div>
            <button
              type="button"
              className="btn-secondary"
              onClick={() => this.setState({ error: null })}
            >
              Повторить
            </button>
          </div>
        </div>
      );
    }
    return this.props.children;
  }
}

interface ToastItem {
  id: number;
  msg: string;
  tone?: "ok" | "warn";
  leaving: boolean;
}

function readStoredTheme(): "system" | "light" | "dark" {
  try {
    const p = new URLSearchParams(window.location.search).get("theme");
    if (p === "light" || p === "dark") return p;
    const val = localStorage.getItem("color-scheme");
    if (val === "light" || val === "dark") return val;
  } catch {}
  return "system";
}

function readInitialPage(): PageId {
  try {
    const p = new URLSearchParams(window.location.search).get("page");
    if (p === "home" || p === "diag" || p === "domains" || p === "settings") return p;
  } catch {}
  return "home";
}

function applyThemeToDocument(choice: "system" | "light" | "dark") {
  const meta = document.querySelector('meta[name="color-scheme"]');
  const content = choice === "system" ? "light dark" : choice;
  if (meta) meta.setAttribute("content", content);
  try {
    if (choice === "system") {
      localStorage.removeItem("color-scheme");
    } else {
      localStorage.setItem("color-scheme", choice);
    }
  } catch {}
}

export function App() {
  const [page, setPage] = useState<PageId>(readInitialPage);
  const [themeChoice, setThemeChoice] = useState<"system" | "light" | "dark">(() => {
    const t = readStoredTheme();
    applyThemeToDocument(t);
    return t;
  });
  const [osDark, setOsDark] = useState(() =>
    window.matchMedia("(prefers-color-scheme: dark)").matches
  );
  const [busyConnect, setBusyConnect] = useState(false);
  const [diagBusy, setDiagBusy] = useState(false);
  const [regionErr, setRegionErr] = useState("");

  const [status, setStatus] = useState<StatusDTO | null>(null);
  const [config, setConfig] = useState<PublicConfigDTO | null>(null);
  const [domains, setDomains] = useState<DomainsDTO>({
    custom_domains: [],
    builtin_count: 68,
    direct_count: 17,
  });
  const [diagReport, setDiagReport] = useState<CausalReport | null>(null);
  const [legacy, setLegacy] = useState<LegacyMigrationPreview | null>(null);
  const [toasts, setToasts] = useState<ToastItem[]>([]);
  const toastSeqRef = useRef(0);
  const lastResolvedRef = useRef<string>("");

  const resolvedTheme: "dark" | "light" =
    themeChoice === "system" ? (osDark ? "dark" : "light") : themeChoice;

  const pushToast = useCallback((msg: string, tone?: "ok" | "warn") => {
    const id = ++toastSeqRef.current;
    setToasts((prev) => [...prev.slice(-3), { id, msg, tone, leaving: false }]);
    window.setTimeout(() => {
      setToasts((prev) => prev.map((t) => (t.id === id ? { ...t, leaving: true } : t)));
      window.setTimeout(() => {
        setToasts((prev) => prev.filter((t) => t.id !== id));
      }, 220);
    }, 2400);
  }, []);

  const refreshAll = useCallback(async () => {
    const [st, cfg, dom] = await Promise.all([
      bridge.getStatus(),
      bridge.getConfig(),
      bridge.getDomains(),
    ]);
    setStatus(st);
    setConfig(cfg);
    setDomains(dom);
  }, []);

  useEffect(() => {
    void refreshAll();
    const timer = window.setInterval(() => {
      void bridge.getStatus().then(setStatus);
    }, 1500);
    return () => window.clearInterval(timer);
  }, [refreshAll]);

  useEffect(() => {
    const mq = window.matchMedia("(prefers-color-scheme: dark)");
    const onMq = (e: MediaQueryListEvent) => setOsDark(e.matches);
    mq.addEventListener("change", onMq);
    const onStorage = (e: StorageEvent) => {
      if (e.key === "color-scheme") {
        const next = readStoredTheme();
        applyThemeToDocument(next);
        setThemeChoice(next);
      }
    };
    window.addEventListener("storage", onStorage);
    return () => {
      mq.removeEventListener("change", onMq);
      window.removeEventListener("storage", onStorage);
    };
  }, []);

  useEffect(() => {
    const root = document.documentElement;
    root.dataset.theme = resolvedTheme;
    const mappedConn =
      status?.state === "connected"
        ? "online"
        : status?.state === "connecting"
        ? "connecting"
        : "offline";
    root.dataset.conn = mappedConn;

    if (lastResolvedRef.current !== resolvedTheme) {
      lastResolvedRef.current = resolvedTheme;
      notifyThemeChange();
    }
  }, [resolvedTheme, status?.state]);

  useEffect(() => {
    const rippleSel =
      ".cta-btn, .btn-accent, .btn-secondary, .nav-btn, .side-toggle, .region-pill, .seg-btn, .radio-card, .switch-row";
    const glowSel = ".card, .cta-btn, .btn-secondary, .kpi-cell, .radio-card";
    let activeGlowEl: HTMLElement | null = null;

    const onPointerDown = (e: PointerEvent) => {
      if (e.button !== 0) return;
      const target = (e.target as Element | null)?.closest?.(rippleSel) as HTMLElement | null;
      if (!target || (target as HTMLButtonElement).disabled) return;
      const rect = target.getBoundingClientRect();
      const size = Math.max(rect.width, rect.height) * 1.4;
      const span = document.createElement("span");
      span.className = "pt-ripple";
      span.style.width = `${size}px`;
      span.style.height = `${size}px`;
      span.style.left = `${e.clientX - rect.left}px`;
      span.style.top = `${e.clientY - rect.top}px`;
      target.appendChild(span);
      window.setTimeout(() => span.remove(), 560);
    };

    const onPointerMove = (e: PointerEvent) => {
      const target = (e.target as Element | null)?.closest?.(glowSel) as HTMLElement | null;
      if (activeGlowEl && activeGlowEl !== target) {
        activeGlowEl.style.removeProperty("--mx");
        activeGlowEl.style.removeProperty("--my");
      }
      activeGlowEl = target;
      if (target) {
        const rect = target.getBoundingClientRect();
        target.style.setProperty("--mx", `${e.clientX - rect.left}px`);
        target.style.setProperty("--my", `${e.clientY - rect.top}px`);
      }
    };

    document.addEventListener("pointerdown", onPointerDown, { passive: true });
    document.addEventListener("pointermove", onPointerMove, { passive: true });
    return () => {
      document.removeEventListener("pointerdown", onPointerDown);
      document.removeEventListener("pointermove", onPointerMove);
    };
  }, []);

  useEffect(() => {
    if (page === "settings" && !legacy) {
      void bridge.getLegacyMigrationPreview().then(setLegacy);
    }
  }, [page, legacy]);

  const handleThemeChange = (choice: "system" | "light" | "dark") => {
    applyThemeToDocument(choice);
    setThemeChoice(choice);
    void bridge.updateSettings({ theme: choice }).then(setConfig);
  };

  const handleToggleDark = () => {
    handleThemeChange(resolvedTheme === "dark" ? "light" : "dark");
  };

  const handleToggleConnect = async () => {
    if (!status) return;
    setBusyConnect(true);
    try {
      const active = status.state !== "disconnected";
      const next = active ? await bridge.disconnect() : await bridge.connect();
      setStatus(next);
      if (active) {
        pushToast("Обход остановлен");
      } else {
        pushToast("Обход подключён", "ok");
      }
    } catch {
      const next = await bridge.getStatus();
      setStatus(next);
    } finally {
      setBusyConnect(false);
    }
  };

  const handleStickyRegion = async (region: string) => {
    setRegionErr("");
    try {
      const next = await bridge.setStickyRegion(region);
      setStatus(next);
      setConfig(await bridge.getConfig());
      pushToast(`Выход: ${next.active_region || region}`);
    } catch (err) {
      setRegionErr(err instanceof Error ? err.message : String(err));
    }
  };

  const handleToggleOAuth = async () => {
    if (!status) return;
    const next = status.oauth_active
      ? await bridge.stopOAuthWindow()
      : await bridge.startOAuthWindow();
    setStatus(next);
    pushToast(next.oauth_active ? "Окно OAuth на 3 мин включено" : "Окно OAuth закрыто");
  };

  const handleLaunchCleanBrowser = async () => {
    const next = await bridge.launchCleanOAuthBrowser();
    setStatus(next);
  };

  useEffect(() => {
    const syncIdle = () => {
      const idle =
        document.hidden || (typeof document.hasFocus === "function" && !document.hasFocus());
      document.documentElement.dataset.idle = idle ? "true" : "false";
    };
    syncIdle();
    document.addEventListener("visibilitychange", syncIdle);
    window.addEventListener("focus", syncIdle);
    window.addEventListener("blur", syncIdle);
    return () => {
      document.removeEventListener("visibilitychange", syncIdle);
      window.removeEventListener("focus", syncIdle);
      window.removeEventListener("blur", syncIdle);
    };
  }, []);

  const handleOpenTelegram = async () => {
    try {
      await bridge.openTelegramProxy();
      pushToast("Telegram Desktop открыт с настройкой SOCKS5", "ok");
    } catch (err) {
      pushToast(err instanceof Error ? err.message : String(err), "warn");
    }
  };

  const handleModeChange = async (mode: "pac" | "tun", fullTUN: boolean) => {
    const next = await bridge.setMode(mode, fullTUN);
    setStatus(next);
    const cfg = await bridge.getConfig();
    setConfig(cfg);
  };

  const handleRunDiag = async () => {
    setDiagBusy(true);
    try {
      const rep = await bridge.runDiagnostics();
      setDiagReport(rep);
    } finally {
      setDiagBusy(false);
    }
  };

  const handleAutoFix = async () => {
    setDiagBusy(true);
    try {
      const rep = await bridge.autoFix();
      setDiagReport(rep);
      setStatus(await bridge.getStatus());
      setConfig(await bridge.getConfig());
      pushToast(
        rep.severity === "ok" ? "Автопочинка выполнена" : rep.headline,
        rep.severity === "ok" ? "ok" : "warn"
      );
    } finally {
      setDiagBusy(false);
    }
  };

  const handleAddDomain = async (domain: string) => {
    const next = await bridge.addCustomDomain(domain);
    setDomains(next);
  };

  const handleAddDomainsBatch = async (list: string[]) => {
    const next = await bridge.addCustomDomainsBatch(list);
    setDomains(next);
  };

  const handleRemoveDomain = async (domain: string) => {
    const next = await bridge.removeCustomDomain(domain);
    setDomains(next);
  };

  const handleUpdateSettings = async (patch: SettingsPatch) => {
    const next = await bridge.updateSettings(patch);
    setConfig(next);
    const st = await bridge.getStatus();
    setStatus(st);
    if (patch.profile && status?.state !== "disconnected") {
      pushToast("Профиль PWP-5 обновлён — переподключение…");
    }
  };

  if (!status || !config) {
    return (
      <div style={{ display: "grid", placeItems: "center", minHeight: "100dvh" }} className="mono muted">
        Инициализация PixelTunnel v4…
      </div>
    );
  }

  return (
    <div className="app-shell">
      <SidebarNav
        activePage={page}
        onSelect={setPage}
        engineState={status.state}
        darkActive={resolvedTheme === "dark"}
        onToggleDark={handleToggleDark}
      />

      <main className="main-stage">
        <GarlandBanner state={status.state} />

        <ViewErrorBoundary resetKey={page}>
          <div className="page-stage" key={page}>
            {page === "home" && (
              <HomeView
                key="home"
                status={status}
                busy={busyConnect}
                regionErr={regionErr}
                onToggleConnect={() => void handleToggleConnect()}
                onSetStickyRegion={(r) => void handleStickyRegion(r)}
                onToggleOAuth={() => void handleToggleOAuth()}
                onLaunchCleanBrowser={() => void handleLaunchCleanBrowser()}
                onOpenTelegram={() => void handleOpenTelegram()}
              />
            )}

            {page === "diag" && (
              <DiagnosticsView
                key="diag"
                report={diagReport}
                busy={diagBusy}
                onRunDiagnostics={handleRunDiag}
                onAutoFix={handleAutoFix}
                onTestSite={(d) => bridge.testSite(d)}
                onAddDomain={handleAddDomain}
              />
            )}

            {page === "domains" && (
              <DomainsView
                key="domains"
                domains={domains}
                onAddDomain={handleAddDomain}
                onAddDomainsBatch={handleAddDomainsBatch}
                onDiscoverDeps={(d) => bridge.discoverSiteDeps(d)}
                onRemoveDomain={handleRemoveDomain}
              />
            )}

            {page === "settings" && (
              <SettingsView
                key="settings"
                config={config}
                legacy={legacy}
                wintunStatus={status.wintun_status}
                themeChoice={themeChoice}
                onThemeChange={handleThemeChange}
                onUpdateSettings={handleUpdateSettings}
                onModeChange={handleModeChange}
              />
            )}
          </div>
        </ViewErrorBoundary>
      </main>

      <div className="toasts" aria-live="polite">
        {toasts.map((t) => (
          <div
            key={t.id}
            className={`toast ${t.leaving ? "is-leaving" : ""}`}
            data-tone={t.tone}
          >
            {t.msg}
          </div>
        ))}
      </div>
    </div>
  );
}

export default App;
