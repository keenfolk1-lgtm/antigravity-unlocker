import { useCallback, useEffect, useLayoutEffect, useRef, useState } from "react";
import { AppWindow, ExternalLink, GlobeLock, Heart, Play, Send, ShieldCheck, Square } from "lucide-react";
import { PrismAsciiCanvas } from "../components/PrismAsciiCanvas";
import { BRAILLE } from "../lib/asciiEngines";
import type { StatusDTO } from "../lib/bridge";

interface HomeViewProps {
  status: StatusDTO;
  busy: boolean;
  regionErr: string;
  onToggleConnect: () => void;
  onSetStickyRegion: (region: string) => void;
  onToggleOAuth: () => void;
  onLaunchCleanBrowser: () => void;
  onOpenTelegram: () => void;
}

function formatUptime(sec: number): string {
  if (!sec || sec < 0) return "00:00";
  const m = Math.floor(sec / 60);
  const s = sec % 60;
  const h = Math.floor(m / 60);
  if (h > 0) return `${h}:${String(m % 60).padStart(2, "0")}:${String(s).padStart(2, "0")}`;
  return `${String(m).padStart(2, "0")}:${String(s).padStart(2, "0")}`;
}

function formatBytes(bytes: number): string {
  if (!bytes || bytes <= 0) return "0 КБ";
  if (bytes < 1024 * 1024) return `${Math.max(1, Math.round(bytes / 1024))} КБ`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} МБ`;
}

function shortenPac(pacUrl: string, httpAddr: string): string {
  if (pacUrl) {
    return pacUrl.replace(/^https?:\/\/127\.0\.0\.1/, "").replace(/^https?:\/\//, "");
  }
  const m = /:(\d+)$/.exec(httpAddr || "");
  return `:${m ? m[1] : "17900"} (готов)`;
}

export function HomeView({
  status,
  busy,
  regionErr,
  onToggleConnect,
  onSetStickyRegion,
  onToggleOAuth,
  onLaunchCleanBrowser,
  onOpenTelegram,
}: HomeViewProps) {
  const [spinIdx, setSpinIdx] = useState(0);
  const pillsRef = useRef<HTMLDivElement>(null);
  const indRef = useRef<HTMLSpanElement>(null);

  const recentLogs = status.recent_logs ?? [];
  const isActive = status.state !== "disconnected";
  const isConnected = status.state === "connected";
  const isConnecting = status.state === "connecting" || busy;

  useEffect(() => {
    if (!isConnecting) return;
    const id = window.setInterval(() => {
      setSpinIdx((i) => (i + 1) % BRAILLE.length);
    }, 85);
    return () => window.clearInterval(id);
  }, [isConnecting]);

  const availRegions = status.available_regions ?? [];
  const countryRegions = availRegions.filter((r) => r.code !== "auto");

  const positionRegionIndicator = useCallback(() => {
    const group = pillsRef.current;
    const ind = indRef.current;
    if (!group || !ind) return;
    const activeBtn = group.querySelector<HTMLButtonElement>('[aria-pressed="true"]');
    if (!activeBtn) {
      ind.style.opacity = "0";
      return;
    }
    ind.style.opacity = "1";
    ind.style.width = `${activeBtn.offsetWidth}px`;
    ind.style.transform = `translateX(${activeBtn.offsetLeft - group.scrollLeft}px)`;
  }, []);

  useLayoutEffect(() => {
    positionRegionIndicator();
  }, [positionRegionIndicator, status.sticky_region, availRegions.length]);

  useEffect(() => {
    window.addEventListener("resize", positionRegionIndicator);
    return () => window.removeEventListener("resize", positionRegionIndicator);
  }, [positionRegionIndicator]);

  const tone: "ok" | "warn" | "idle" = isConnected ? "ok" : isActive ? "warn" : "idle";
  const stateText = isConnected ? "Подключён" : isActive ? "Подключение…" : "Остановлен";
  const cardStatusTitle = isConnected
    ? "Обход работает"
    : isConnecting
    ? "Подключение…"
    : "Обход остановлен";
  const litBars = isConnected
    ? status.rtt_ms > 0 && status.rtt_ms >= 120
      ? 3
      : 4
    : isActive
    ? 2
    : 0;
  const latencyText = isConnected
    ? status.rtt_ms > 0
      ? `${status.rtt_ms} мс`
      : "— мс"
    : isActive
    ? "… мс"
    : "— мс";
  const statusSub = isConnected
    ? `${status.active_node || "PWP-5"} · ${status.active_region}`
    : isActive
    ? "Подключение к узлам…"
    : `Нажмите «Подключить обход», Smart PAC :${(status.http_addr || "127.0.0.1:17900").split(":").pop()}`;

  const socksPort = (/:(\d+)$/.exec(status.socks5_addr || "")?.[1]) || "17898";

  return (
    <div className="view-stack">
      <div className="view-head">
        <div>
          <h1 className="view-title">Обход для&nbsp;AI и&nbsp;IDE</h1>
          <p className="view-subtitle">
            Единый Go-движок <span className="mono">PWP-5</span> и&nbsp;точечный Smart&nbsp;PAC для Antigravity, Claude, OpenAI и&nbsp;GitHub без&nbsp;вмешательства в&nbsp;российские сайты.
          </p>
        </div>
        <span className="status-pill" data-tone={tone}>
          <span className="status-dot" />
          <span className="mono">{isConnected ? status.active_transport || "PWP-5" : stateText}</span>
        </span>
      </div>

      {status.legacy_running_notice && (
        <div className="notice-box" data-tone="warn">
          {status.legacy_running_notice}
        </div>
      )}

      <div className="hero-grid">
        <div className="card" style={{ display: "flex", flexDirection: "column", gap: 10 }}>
          <div className="row-between">
            <strong style={{ fontSize: 14 }}>{cardStatusTitle}</strong>
            <div className="sig-row">
              <div className="sig-bars" aria-hidden="true">
                {[0, 1, 2, 3].map((idx) => (
                  <span key={idx} className={`sig-bar ${idx < litBars ? "is-lit" : ""}`} />
                ))}
              </div>
              <span className="latency-val">{latencyText}</span>
            </div>
          </div>

          <PrismAsciiCanvas
            state={isConnecting ? "connecting" : status.state}
          />

          <div className="row-between" style={{ gap: 6 }}>
            <div className="muted">{statusSub}</div>
            {status.external_desync_tool && (
              <span
                className="domain-tag"
                style={{
                  fontSize: 11,
                  borderColor: "var(--ok-border)",
                  background: "var(--ok-soft)",
                  color: "var(--ok)",
                }}
              >
                Совместим: {status.external_desync_tool}
              </span>
            )}
          </div>

          <div className="spec-strip">
            <div className="spec-cell">
              <span className="muted">Режим</span>
              <span className="mono">
                {status.mode === "tun"
                  ? status.full_tun
                    ? "Full TUN"
                    : "Системный TUN"
                  : "Умный обход"}
              </span>
            </div>
            <div className="spec-cell">
              <span className="muted">Регион</span>
              <span className="mono">{status.active_region}</span>
            </div>
          </div>
        </div>

        <div className="card" style={{ display: "flex", flexDirection: "column", justifyContent: "space-between", gap: 12 }}>
          <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
            <button
              type="button"
              className="cta-btn"
              data-active={isActive ? "true" : "false"}
              data-state={isConnecting ? "connecting" : isConnected ? "online" : "offline"}
              disabled={busy}
              onClick={onToggleConnect}
            >
              <span className="cta-sheen" aria-hidden="true" />
              {isConnecting ? (
                <span className="mono" aria-hidden="true">{BRAILLE[spinIdx]}</span>
              ) : isActive ? (
                <Square size={15} />
              ) : (
                <Play size={15} />
              )}
              <span>{isActive ? "Остановить обход" : "Подключить обход"}</span>
            </button>

            <div className="notice-box" style={{ fontSize: 12 }}>
              <div className="row-between">
                <span>
                  {status.mode === "tun"
                    ? status.full_tun
                      ? "Режим: Full TUN"
                      : "Режим: Системный TUN"
                    : "Точечный Smart PAC (без прав Администратора)"}
                </span>
                <span className="mono muted">
                  {status.system_proxy_applied ? "PAC в системе" : isActive ? "Изолированный порт" : "Готов"}
                </span>
              </div>
              <div className="muted" style={{ marginTop: 3 }}>
                Полностью бесплатно для&nbsp;AI и&nbsp;инструментов разработки. Российские сайты и&nbsp;банки идут напрямую.
              </div>
            </div>
          </div>

          <div className="row-between" style={{ gap: 8, flexWrap: "wrap" }}>
            <button
              type="button"
              className="btn-secondary"
              onClick={onOpenTelegram}
              title={`Подключить Telegram Desktop через SOCKS5 127.0.0.1:${socksPort} без конфликта с zapret`}
            >
              <Send size={13} />
              <span>Telegram (SOCKS5)</span>
            </button>
            <a
              href="https://ai.pixelstore.space/donate"
              target="_blank"
              rel="noreferrer"
              className="btn-secondary"
              style={{ textDecoration: "none" }}
              title="Поддержать проект PixelTunnel"
            >
              <Heart size={13} />
              <span>Донат</span>
              <ExternalLink size={12} />
            </a>
          </div>
        </div>
      </div>

      {/* Sticky Region + Clean OAuth 3m Card */}
      <div className="feature-grid">
        <div className="card">
          <div className="card-title">
            <span style={{ display: "inline-flex", alignItems: "center", gap: 6, whiteSpace: "nowrap" }}>
              <GlobeLock size={15} />
              <span>Регион-якорь</span>
            </span>
            <span className="mono muted" style={{ whiteSpace: "nowrap", fontSize: 11.5 }}>
              Выход: {status.active_region}
            </span>
          </div>
          <div className="muted" style={{ marginBottom: 10 }}>
            Фиксирует AI-трафик на&nbsp;выбранной стране, чтобы аккаунт не&nbsp;прыгал между регионами.
          </div>
          {countryRegions.length <= 1 ? (
            <div className="notice-box" style={{ fontSize: 12 }}>
              {countryRegions.length === 1 ? (
                <>
                  Единственный быстрый узел: <strong>{countryRegions[0].label}</strong>
                  {countryRegions[0].hint ? <span className="muted"> ({countryRegions[0].hint})</span> : null}
                </>
              ) : (
                <span className="muted">Список узлов загрузится из манифеста после старта.</span>
              )}
            </div>
          ) : (
            <div ref={pillsRef} className="region-pills" role="group" aria-label="Выбор страны якоря">
              <span ref={indRef} className="region-indicator" aria-hidden="true" />
              {availRegions.map((reg) => {
                const selected = status.sticky_region.toUpperCase() === reg.code.toUpperCase();
                return (
                  <button
                    key={reg.code}
                    type="button"
                    className="region-pill"
                    data-tier={reg.status}
                    aria-pressed={selected}
                    title={reg.hint || undefined}
                    onClick={() => onSetStickyRegion(reg.code)}
                  >
                    <span>{reg.label}</span>
                    {reg.status === "backup" && <span className="region-tag">резерв</span>}
                  </button>
                );
              })}
            </div>
          )}
          {regionErr && (
            <div className="notice-box" data-tone="warn" style={{ marginTop: 8 }}>
              {regionErr}
            </div>
          )}
        </div>

        <div className="card">
          <div className="card-title">
            <span style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
              <ShieldCheck size={15} />
              <span>Чистый OAuth (3&nbsp;мин)</span>
            </span>
            <span
              className="status-pill"
              data-tone={status.oauth_active ? "ok" : "idle"}
              style={{ padding: "2px 8px", fontSize: 11 }}
            >
              <span className="status-dot" />
              <span className="mono">
                {status.oauth_active ? formatUptime(status.oauth_remaining_sec) : "Готов"}
              </span>
            </span>
          </div>
          <div className="muted" style={{ marginBottom: 8 }}>
            Направляет <span className="mono">accounts.google.com</span>, <span className="mono">challenges.cloudflare.com</span>{" "}
            и&nbsp;{Math.max(1, status.oauth_hosts_count - 2)}&nbsp;OAuth-хостов через одну страну с&nbsp;отключённым QUIC.
          </div>
          {status.oauth_active && (
            <div className="oauth-track" aria-hidden="true">
              <div
                className="oauth-bar"
                style={{
                  transform: `scaleX(${Math.max(0, Math.min(1, (status.oauth_remaining_sec || 0) / 180))})`,
                }}
              />
            </div>
          )}
          <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
            <button
              type="button"
              className={status.oauth_active ? "btn-secondary" : "btn-accent"}
              onClick={onToggleOAuth}
            >
              <span>{status.oauth_active ? "Завершить окно OAuth" : "Включить 3 мин OAuth"}</span>
            </button>
            <button type="button" className="btn-secondary" onClick={onLaunchCleanBrowser}>
              <AppWindow size={13} />
              <span>Открыть чистое окно</span>
            </button>
          </div>
          {status.clean_browser_note && (
            <div className="notice-box" data-tone="ok" style={{ marginTop: 8, fontSize: 11.5 }}>
              {status.clean_browser_note}
            </div>
          )}
        </div>
      </div>

      {status.last_error && (
        <div className="notice-box" data-tone="bad">
          <strong>Ошибка:</strong> {status.last_error}
        </div>
      )}

      <div className="kpi-grid">
        <div className="kpi-cell">
          <div className="kpi-label">Отклик</div>
          <div className="kpi-value">{status.rtt_ms > 0 ? `${status.rtt_ms} мс` : "—"}</div>
        </div>
        <div className="kpi-cell">
          <div className="kpi-label">Аптайм</div>
          <div className="kpi-value">{isActive ? formatUptime(status.uptime_sec) : "00:00"}</div>
        </div>
        <div className="kpi-cell">
          <div className="kpi-label">Трафик</div>
          <div className="kpi-value" style={{ fontSize: 12.5 }}>
            ↑ {formatBytes(status.bytes_tx)} / ↓ {formatBytes(status.bytes_rx)}
          </div>
        </div>
        <div className="kpi-cell">
          <div className="kpi-label">Smart PAC</div>
          <div className="kpi-value" style={{ fontSize: 12 }}>
            {shortenPac(status.pac_url, status.http_addr)}
          </div>
        </div>
      </div>

      <div className="card">
        <div className="card-title">
          <span style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
            <ShieldCheck size={15} />
            <span>Журнал движка</span>
          </span>
          <span className="mono muted">
            SOCKS5 {status.socks5_addr || "127.0.0.1:17898"}
            {status.manifest_version > 0 ? ` · v${status.manifest_version}` : ""}
          </span>
        </div>
        {recentLogs.length === 0 ? (
          <div className="muted">Нажмите «Подключить обход», чтобы увидеть события PWP-5 / Smart PAC.</div>
        ) : (
          <div style={{ display: "flex", flexDirection: "column", gap: 4, maxHeight: 105, overflowY: "auto" }}>
            {recentLogs.slice(-4).map((l, idx) => (
              <div key={idx} className="mono" style={{ fontSize: 11.5, color: "var(--muted)" }}>
                [{l.time}] {l.level}: <span style={{ color: "var(--ink)" }}>{l.msg}</span>{" "}
                {l.detail && <span>({l.detail})</span>}
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
