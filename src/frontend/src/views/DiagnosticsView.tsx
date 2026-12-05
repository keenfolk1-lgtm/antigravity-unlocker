import { useEffect, useState } from "react";
import { Check, Copy, Globe, Plus, RefreshCw } from "lucide-react";
import { AsciiDiagCanvas } from "../components/AsciiDiagCanvas";
import { BRAILLE } from "../lib/asciiEngines";
import type { CausalReport, NodeStatus, SiteTestResult } from "../lib/bridge";

const DEFAULT_NODES: NodeStatus[] = [
  { id: "net", label: "Сеть", state: "idle", latency_ms: 0, summary: "—" },
  { id: "transport", label: "PWP-5", state: "idle", latency_ms: 0, summary: "—" },
  { id: "pac", label: "PAC", state: "idle", latency_ms: 0, summary: "—" },
  { id: "hygiene", label: "Антибан / ОС", state: "idle", latency_ms: 0, summary: "—" },
  { id: "ai", label: "AI API", state: "idle", latency_ms: 0, summary: "—" },
];

interface DiagnosticsViewProps {
  report: CausalReport | null;
  busy: boolean;
  onRunDiagnostics: () => Promise<void>;
  onTestSite: (domain: string) => Promise<SiteTestResult>;
  onAddDomain: (domain: string) => Promise<void>;
}

export function DiagnosticsView({
  report,
  busy,
  onRunDiagnostics,
  onTestSite,
  onAddDomain,
}: DiagnosticsViewProps) {
  const [siteInput, setSiteInput] = useState("claude.ai");
  const [siteBusy, setSiteBusy] = useState(false);
  const [siteResult, setSiteResult] = useState<SiteTestResult | null>(null);
  const [siteError, setSiteError] = useState("");
  const [copied, setCopied] = useState(false);
  const [spinIdx, setSpinIdx] = useState(0);

  useEffect(() => {
    if (!busy) return;
    const id = window.setInterval(() => {
      setSpinIdx((i) => (i + 1) % BRAILLE.length);
    }, 85);
    return () => window.clearInterval(id);
  }, [busy]);

  const nodes = report?.nodes ?? DEFAULT_NODES;

  const handleCopy = async () => {
    if (!report) return;
    try {
      await navigator.clipboard.writeText(report.plain_report);
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    } catch {
      setCopied(false);
    }
  };

  const handleSiteCheck = async (e: React.FormEvent) => {
    e.preventDefault();
    setSiteBusy(true);
    setSiteError("");
    try {
      const res = await onTestSite(siteInput);
      setSiteResult(res);
    } catch (err) {
      setSiteError(err instanceof Error ? err.message : String(err));
      setSiteResult(null);
    } finally {
      setSiteBusy(false);
    }
  };

  const sevTone =
    report?.severity === "critical" ? "bad" : report?.severity === "warn" ? "warn" : "ok";

  return (
    <div className="view-stack">
      <div className="view-head">
        <div>
          <h1 className="view-title">Диагностика 3.0</h1>
          <p className="view-subtitle">
            5-узловой сканер причинности (100% Zero-Telemetry) и&nbsp;проверка доступности доменов.
          </p>
        </div>
        <div style={{ display: "flex", gap: 8 }}>
          {report && (
            <button type="button" className="btn-secondary" onClick={() => void handleCopy()}>
              {copied ? <Check size={14} /> : <Copy size={14} />}
              <span>{copied ? "Скопировано" : "Скопировать отчёт"}</span>
            </button>
          )}
          <button
            type="button"
            className="btn-accent"
            disabled={busy}
            onClick={() => void onRunDiagnostics()}
          >
            {busy ? (
              <span className="mono" aria-hidden="true">{BRAILLE[spinIdx]}</span>
            ) : (
              <RefreshCw size={14} />
            )}
            <span>{busy ? "Проверка…" : "Проверить всё"}</span>
          </button>
        </div>
      </div>

      <div className="card">
        <div className="card-title">
          <span>5-узловой срез</span>
          <span className="mono muted">{report?.generated_at || "Нажмите «Проверить всё»"}</span>
        </div>
        <AsciiDiagCanvas nodes={nodes} busy={busy} />
        <div className="scanner-row">
          {nodes.map((node) => (
            <div key={node.id} className="scan-node" data-state={node.state}>
              <div className="scan-node-label">{node.label}</div>
              <div className="scan-node-val">{node.summary}</div>
            </div>
          ))}
        </div>
      </div>

      {report && (
        <div className="card" style={{ display: "flex", flexDirection: "column", gap: 10 }}>
          <div className="row-between">
            <strong>{report.headline}</strong>
            <span className="status-pill" data-tone={sevTone}>
              <span className="status-dot" />
              <span className="mono">{report.root_cause_id}</span>
            </span>
          </div>
          <p className="muted" style={{ margin: 0, color: "var(--ink)" }}>
            {report.explanation}
          </p>
          {(report.actions ?? []).map((act) => (
            <div key={act.id} className="notice-box" data-tone="warn">
              <div className="row-between">
                <div>
                  <strong>{act.title}</strong>
                  <div className="muted" style={{ marginTop: 2 }}>{act.detail}</div>
                </div>
              </div>
            </div>
          ))}
        </div>
      )}

      <div className="card">
        <div className="card-title">
          <span style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
            <Globe size={15} />
            <span>Проверка сайта</span>
          </span>
        </div>
        <form onSubmit={(e) => void handleSiteCheck(e)}>
          <div className="input-row">
            <input
              type="text"
              className="text-input"
              placeholder="Например: claude.ai или cursor.sh"
              value={siteInput}
              onChange={(e) => setSiteInput(e.target.value)}
            />
            <button type="submit" className="btn-secondary" disabled={siteBusy || !siteInput.trim()}>
              {siteBusy ? "Проверка…" : "Проверить"}
            </button>
          </div>
        </form>

        {siteError && (
          <div className="notice-box" data-tone="bad" style={{ marginTop: 10 }}>
            {siteError}
          </div>
        )}

        {siteResult && (
          <div
            className="notice-box"
            data-tone={siteResult.status === "ok" ? "ok" : "warn"}
            style={{ marginTop: 10 }}
          >
            <div className="row-between">
              <div>
                <strong className="mono">{siteResult.domain}</strong> · маршрут PAC:{" "}
                <strong className="mono">{siteResult.pac_route}</strong>{" "}
                {siteResult.latency_ms > 0 && (
                  <span className="mono muted">({siteResult.latency_ms} мс)</span>
                )}
                <div className="muted" style={{ marginTop: 3 }}>{siteResult.summary}</div>
              </div>
              {siteResult.suggest_add && (
                <button
                  type="button"
                  className="btn-accent"
                  onClick={() => void onAddDomain(siteResult.domain)}
                >
                  <Plus size={14} />
                  <span>В мои домены</span>
                </button>
              )}
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
