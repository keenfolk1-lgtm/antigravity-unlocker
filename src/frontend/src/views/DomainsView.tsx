import { useState } from "react";
import { Globe, Plus, Search, X } from "lucide-react";
import type { DomainsDTO, SiteDepsResult } from "../lib/bridge";

interface DomainsViewProps {
  domains: DomainsDTO;
  onAddDomain: (domain: string) => Promise<void>;
  onAddDomainsBatch: (domains: string[]) => Promise<void>;
  onDiscoverDeps: (domain: string) => Promise<SiteDepsResult>;
  onRemoveDomain: (domain: string) => Promise<void>;
}

const QUICK_PROBES = ["perplexity.ai", "notion.so", "linear.app", "figma.com"];

export function DomainsView({
  domains,
  onAddDomain,
  onAddDomainsBatch,
  onDiscoverDeps,
  onRemoveDomain,
}: DomainsViewProps) {
  const customDomains = domains?.custom_domains ?? [];
  const [domainInput, setDomainInput] = useState("");
  const [domainErr, setDomainErr] = useState("");

  const [probeInput, setProbeInput] = useState("perplexity.ai");
  const [probeBusy, setProbeBusy] = useState(false);
  const [probeErr, setProbeErr] = useState("");
  const [depsResult, setDepsResult] = useState<SiteDepsResult | null>(null);

  const submitDomain = async (e: React.FormEvent) => {
    e.preventDefault();
    setDomainErr("");
    try {
      await onAddDomain(domainInput);
      setDomainInput("");
    } catch (err) {
      setDomainErr(err instanceof Error ? err.message : String(err));
    }
  };

  const runDiscover = async (target: string) => {
    setProbeBusy(true);
    setProbeErr("");
    try {
      const res = await onDiscoverDeps(target);
      setDepsResult(res);
    } catch (err) {
      setProbeErr(err instanceof Error ? err.message : String(err));
      setDepsResult(null);
    } finally {
      setProbeBusy(false);
    }
  };

  const addAllDiscovered = async () => {
    if (!depsResult || (depsResult.all_to_add ?? []).length === 0) return;
    await onAddDomainsBatch(depsResult.all_to_add);
    await runDiscover(depsResult.domain);
  };

  return (
    <div className="view-stack">
      <div className="view-head">
        <div>
          <h1 className="view-title">Домены</h1>
          <p className="view-subtitle">
            Добавляйте нужные сайты и&nbsp;находите их&nbsp;скрытые домены авторизации/API в&nbsp;1&nbsp;клик — бесплатно и&nbsp;без&nbsp;ограничений.
          </p>
        </div>
      </div>

      {/* DiscoverDeps Card (Safe replacement for full pass-through capture) */}
      <div className="card">
        <div className="card-title">
          <span style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
            <Search size={15} />
            <span>Проверить сайт и&nbsp;найти зависимости</span>
          </span>
          <span className="muted">Direct vs Туннель + скрытые CDN/Auth</span>
        </div>

        <form
          onSubmit={(e) => {
            e.preventDefault();
            void runDiscover(probeInput);
          }}
        >
          <div className="input-row">
            <input
              type="text"
              className="text-input"
              placeholder="Вставьте домен или URL (например: perplexity.ai)"
              value={probeInput}
              onChange={(e) => setProbeInput(e.target.value)}
            />
            <button type="submit" className="btn-accent" disabled={probeBusy || !probeInput.trim()}>
              <Search size={14} />
              <span>{probeBusy ? "Поиск…" : "Найти"}</span>
            </button>
          </div>
        </form>

        <div style={{ display: "flex", flexWrap: "wrap", gap: 6, marginTop: 8 }}>
          {QUICK_PROBES.map((q) => (
            <button
              key={q}
              type="button"
              className="dep-chip-btn"
              onClick={() => {
                setProbeInput(q);
                void runDiscover(q);
              }}
            >
              {q}
            </button>
          ))}
        </div>

        {probeErr && (
          <div className="notice-box" data-tone="bad" style={{ marginTop: 8 }}>
            {probeErr}
          </div>
        )}

        {depsResult && (
          <div
            className="notice-box"
            data-tone={depsResult.already_proxy ? "ok" : "warn"}
            style={{ marginTop: 10 }}
          >
            <div className="row-between">
              <div>
                <strong className="mono">{depsResult.domain}</strong> · маршрут:{" "}
                <strong className="mono">{depsResult.pac_route}</strong>{" "}
                <span className="mono muted">({depsResult.latency_ms} мс)</span>
                <div className="muted" style={{ marginTop: 3 }}>{depsResult.summary}</div>
              </div>
              {depsResult.suggest_add && (
                <button
                  type="button"
                  className="btn-accent"
                  onClick={() => void addAllDiscovered()}
                >
                  <Plus size={14} />
                  <span>Добавить всё ({(depsResult.all_to_add ?? []).length})</span>
                </button>
              )}
            </div>

            {(depsResult.companion_domains ?? []).length > 0 && (
              <div className="domain-list" style={{ marginTop: 8 }}>
                {(depsResult.companion_domains ?? []).map((comp) => (
                  <span key={comp} className="domain-tag">{comp}</span>
                ))}
              </div>
            )}
          </div>
        )}
      </div>

      <div className="card">
        <div className="card-title">
          <span style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
            <Globe size={15} />
            <span>Мои домены</span>
          </span>
          <span className="mono muted">{customDomains.length} шт.</span>
        </div>

        <form onSubmit={(e) => void submitDomain(e)}>
          <div className="input-row">
            <input
              type="text"
              className="text-input"
              placeholder="Добавить вручную (например: api.example.com)"
              value={domainInput}
              onChange={(e) => setDomainInput(e.target.value)}
            />
            <button type="submit" className="btn-secondary" disabled={!domainInput.trim()}>
              <Plus size={14} />
              <span>Добавить</span>
            </button>
          </div>
        </form>

        {domainErr && (
          <div className="notice-box" data-tone="bad" style={{ marginTop: 8 }}>
            {domainErr}
          </div>
        )}

        <div className="domain-list">
          {customDomains.length === 0 ? (
            <span className="muted">
              Пользовательских доменов пока нет — работают встроенные правила Smart PAC.
            </span>
          ) : (
            customDomains.map((dom) => (
              <span key={dom} className="domain-tag">
                <span>{dom}</span>
                <button
                  type="button"
                  className="domain-remove-btn"
                  aria-label={`Удалить ${dom}`}
                  onClick={() => void onRemoveDomain(dom)}
                  style={{ display: "inline-flex", alignItems: "center", justifyContent: "center", color: "var(--muted)" }}
                >
                  <X size={13} />
                </button>
              </span>
            ))
          )}
        </div>
      </div>

      <div className="card">
        <div className="card-title">
          <span>Встроенные правила Smart PAC</span>
        </div>
        <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(220px, 1fr))", gap: 8 }}>
          <div className="kpi-cell">
            <div className="row-between">
              <strong style={{ fontSize: 12.5 }}>AI и&nbsp;IDE</strong>
              <span className="mono" style={{ fontSize: 11.5, color: "var(--accent)" }}>Через обход</span>
            </div>
            <div className="muted" style={{ marginTop: 4 }}>
              <span className="mono">{domains.builtin_count}</span> доменов (Antigravity, AI Studio, Claude, OpenAI, Cursor, GitHub/MCP)
            </div>
          </div>

          <div className="kpi-cell">
            <div className="row-between">
              <strong style={{ fontSize: 12.5 }}>Российские сайты</strong>
              <span className="mono" style={{ fontSize: 11.5, color: "var(--ok)" }}>Напрямую</span>
            </div>
            <div className="muted" style={{ marginTop: 4 }}>
              Зоны <span className="mono">.ru, .рф, .su, .by</span> и&nbsp;<span className="mono">{domains.direct_count}</span> локальных сервисов
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
