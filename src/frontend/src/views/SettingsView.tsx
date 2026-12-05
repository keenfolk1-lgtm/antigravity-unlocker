import { useEffect, useState } from "react";
import type { LegacyMigrationPreview, PublicConfigDTO, SettingsPatch } from "../lib/bridge";

interface SettingsViewProps {
  config: PublicConfigDTO;
  legacy: LegacyMigrationPreview | null;
  wintunStatus: string;
  themeChoice: "system" | "light" | "dark";
  onThemeChange: (choice: "system" | "light" | "dark") => void;
  onUpdateSettings: (patch: SettingsPatch) => Promise<void>;
  onModeChange: (mode: "pac" | "tun", fullTUN: boolean) => Promise<void>;
}

const PROFILES: { id: "auto" | "stealth" | "ip-bypass"; title: string; desc: string }[] = [
  {
    id: "auto",
    title: "Авто (рекомендуется)",
    desc: "Лестница PWP-5: PWP-5 Direct -> Phantom-TLS -> Hydra-16 v2.",
  },
  {
    id: "stealth",
    title: "Макс. скрытность (Hydra-16 Anti-16KB)",
    desc: "Принудительно режет трафик под 16 КБ ТСПУ-лимит провайдера.",
  },
  {
    id: "ip-bypass",
    title: "Обход IP-блоков",
    desc: "Приоритет Phantom-TLS и Cloudflare WS + резервные DoH-TXT адреса.",
  },
];

export function SettingsView({
  config,
  legacy,
  wintunStatus,
  themeChoice,
  onThemeChange,
  onUpdateSettings,
  onModeChange,
}: SettingsViewProps) {
  const [osDark, setOsDark] = useState(() =>
    window.matchMedia("(prefers-color-scheme: dark)").matches
  );
  const [tunErr, setTunErr] = useState("");

  useEffect(() => {
    const mq = window.matchMedia("(prefers-color-scheme: dark)");
    const onChange = (e: MediaQueryListEvent) => setOsDark(e.matches);
    mq.addEventListener("change", onChange);
    return () => mq.removeEventListener("change", onChange);
  }, []);

  const toggleTUN = async () => {
    setTunErr("");
    try {
      const nextMode = config.mode === "tun" ? "pac" : "tun";
      await onModeChange(nextMode, nextMode === "tun" ? config.full_tun : false);
    } catch (err) {
      setTunErr(err instanceof Error ? err.message : String(err));
    }
  };

  return (
    <div className="view-stack">
      <div className="view-head">
        <div>
          <h1 className="view-title">Настройки</h1>
          <p className="view-subtitle">
            Тема оформления, профиль <span className="mono">PWP-5</span>, системный прокси и&nbsp;изоляция от&nbsp;старой версии.
          </p>
        </div>
      </div>

      <div className="card">
        <div className="card-title">
          <span>Тема оформления</span>
          <span className="muted">Соблюдает системный light/dark без вспышки при запуске</span>
        </div>
        <div style={{ display: "grid", gridTemplateColumns: "repeat(3, 1fr)", gap: 6 }} className="segmented" role="group" aria-label="Выбор темы">
          <button
            type="button"
            className="seg-btn"
            aria-pressed={themeChoice === "system"}
            onClick={() => onThemeChange("system")}
          >
            Система ({osDark ? "тёмная" : "светлая"})
          </button>
          <button
            type="button"
            className="seg-btn"
            aria-pressed={themeChoice === "light"}
            onClick={() => onThemeChange("light")}
          >
            Светлая
          </button>
          <button
            type="button"
            className="seg-btn"
            aria-pressed={themeChoice === "dark"}
            onClick={() => onThemeChange("dark")}
          >
            Тёмная
          </button>
        </div>
      </div>

      <div className="card">
        <div className="card-title">
          <span>Профиль PWP-5 транспорта</span>
        </div>
        <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
          {PROFILES.map((p) => {
            const active = config.profile === p.id;
            return (
              <button
                key={p.id}
                type="button"
                onClick={() => void onUpdateSettings({ profile: p.id })}
                style={{
                  padding: "10px 12px",
                  borderRadius: "var(--radius-md)",
                  border: active ? "1px solid var(--accent-border)" : "1px solid var(--border)",
                  background: active ? "var(--accent-soft)" : "var(--bg)",
                }}
              >
                <div className="row-between">
                  <strong style={{ fontSize: 13 }}>{p.title}</strong>
                  {active && <span className="mono" style={{ fontSize: 11, color: "var(--accent)" }}>АКТИВЕН</span>}
                </div>
                <div className="muted" style={{ marginTop: 2 }}>{p.desc}</div>
              </button>
            );
          })}
        </div>
      </div>

      <div className="card">
        <div className="card-title">
          <span>Маршрутизация и&nbsp;системный перехват</span>
          <span className="mono muted">{config.mode === "tun" ? "TUN активен" : "Smart PAC"}</span>
        </div>

        <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
          <button
            type="button"
            role="switch"
            aria-checked={config.apply_system_proxy}
            className={`switch-row ${config.apply_system_proxy ? "is-on" : ""}`}
            onClick={() => void onUpdateSettings({ apply_system_proxy: !config.apply_system_proxy })}
          >
            <span className="switch-box" aria-hidden="true" />
            <div>
              <strong style={{ fontSize: 13 }}>Применять системный Smart PAC Windows</strong>
              <div className="muted" style={{ marginTop: 2 }}>
                При включении прописывает точечный <span className="mono">AutoConfigURL</span> для браузеров и&nbsp;IDE, при остановке аккуратно откатывает обратно.
              </div>
            </div>
          </button>

          <button
            type="button"
            role="switch"
            aria-checked={config.fail_closed_region}
            className={`switch-row ${config.fail_closed_region ? "is-on" : ""}`}
            onClick={() => void onUpdateSettings({ fail_closed_region: !config.fail_closed_region })}
          >
            <span className="switch-box" aria-hidden="true" />
            <div>
              <strong style={{ fontSize: 13 }}>Спрашивать перед сменой страны (Fail-Closed AI)</strong>
              <div className="muted" style={{ marginTop: 2 }}>
                Если текущая страна недоступна, не&nbsp;переключает AI-аккаунт в&nbsp;другой регион молча без вашего подтверждения.
              </div>
            </div>
          </button>

          <button
            type="button"
            role="switch"
            aria-checked={config.mode === "tun"}
            className={`switch-row ${config.mode === "tun" ? "is-on" : ""}`}
            onClick={() => void toggleTUN()}
          >
            <span className="switch-box" aria-hidden="true" />
            <div>
              <strong style={{ fontSize: 13 }}>Системный TUN-адаптер (бесплатно)</strong>
              <div className="muted" style={{ marginTop: 2 }}>
                Перехватывает весь трафик (требует прав Администратора). При включённом&nbsp;zapret может ломать YouTube&nbsp;&mdash; для&nbsp;Telegram используйте кнопку &laquo;Telegram (SOCKS5)&raquo; на&nbsp;Главной.
              </div>
            </div>
          </button>

          {tunErr && (
            <div className="notice-box" data-tone="warn">
              {tunErr}
            </div>
          )}

          {config.mode === "tun" && (
            <>
              <div className="notice-box" style={{ fontSize: 12 }}>
                <strong>wintun.dll:</strong> <span className="mono">{wintunStatus}</span>
              </div>

              <button
                type="button"
                role="switch"
                aria-checked={config.full_tun}
                className={`switch-row ${config.full_tun ? "is-on" : ""}`}
                onClick={() => void onModeChange("tun", !config.full_tun)}
              >
                <span className="switch-box" aria-hidden="true" />
                <div>
                  <strong style={{ fontSize: 13 }}>Направлять AI-порты и&nbsp;SSH/Git :22 через TUN</strong>
                  <div className="muted" style={{ marginTop: 2 }}>
                    Дополнительно маршрутизирует консольные утилиты и&nbsp;нестандартные порты разработки.
                  </div>
                </div>
              </button>
            </>
          )}
        </div>
      </div>

      <div className="card">
        <div className="card-title">
          <span>Изоляция и&nbsp;совместимость со&nbsp;старым v3.1.0</span>
        </div>
        <div className="notice-box" data-tone="ok" style={{ marginBottom: 10 }}>
          Работает на&nbsp;отдельных портах{" "}
          <span className="mono">
            HTTP/PAC :{config.http_proxy_port} · SOCKS5 :{config.socks_port}
          </span>{" "}
          и&nbsp;хранит конфиг в{" "}
          <span className="mono">%LOCALAPPDATA%\PixelTunnel_v4</span>, не&nbsp;затрагивая файлы старого{" "}
          <span className="mono">v3.1.0</span>.
        </div>

        <div className="notice-box">
          <div>
            <strong>Старый профиль v3.1.0 (только чтение):</strong>{" "}
            {legacy ? legacy.note : "Сканирование…"}
          </div>
          {legacy?.found && (
            <div className="muted" style={{ marginTop: 4 }}>
              Папка: <span className="mono">{legacy.source_dir}</span> · Доменов:{" "}
              <span className="mono">{(legacy.custom_domains ?? []).length}</span>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
