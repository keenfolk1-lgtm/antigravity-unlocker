export interface LogDTO {
  time: string;
  level: string;
  msg: string;
  detail?: string;
}

export interface RegionOptionDTO {
  code: string;
  label: string;
  status: "fast" | "backup" | "limited";
  hint: string;
}

export interface StatusDTO {
  state: "disconnected" | "connecting" | "connected";
  mode: "pac" | "tun";
  full_tun: boolean;
  profile: "auto" | "stealth" | "ip-bypass";
  sticky_region: string;
  active_region: string;
  available_regions: RegionOptionDTO[];
  active_node: string;
  fail_closed_region: boolean;
  device_id_masked: string;
  active_transport: string;
  rtt_ms: number;
  uptime_sec: number;
  bytes_tx: number;
  bytes_rx: number;
  pac_url: string;
  http_addr: string;
  socks5_addr: string;
  system_proxy_applied: boolean;
  manifest_version: number;
  external_desync_tool?: string;
  legacy_running_notice?: string;
  last_error?: string;
  wintun_status: string;
  oauth_active: boolean;
  oauth_remaining_sec: number;
  oauth_hosts_count: number;
  clean_browser_cmd: string;
  clean_browser_note?: string;
  recent_logs: LogDTO[];
}

export interface PublicConfigDTO {
  mode: "pac" | "tun";
  full_tun: boolean;
  profile: "auto" | "stealth" | "ip-bypass";
  sticky_region: string;
  fail_closed_region: boolean;
  device_id_masked: string;
  pac_port: number;
  http_proxy_port: number;
  socks_port: number;
  apply_system_proxy: boolean;
  autostart: boolean;
  theme: "system" | "light" | "dark";
  config_path: string;
}

export interface DomainsDTO {
  custom_domains: string[];
  builtin_count: number;
  direct_count: number;
}

export interface NodeStatus {
  id: string;
  label: string;
  state: "idle" | "ok" | "warn" | "fail";
  latency_ms: number;
  summary: string;
}

export interface AdviceCard {
  id: string;
  title: string;
  detail: string;
  action?: string;
}

export interface ServiceCheck {
  name: string;
  host: string;
  ok: boolean;
  status: number;
  latency_ms: number;
  detail: string;
}

export interface CausalReport {
  root_cause_id: string;
  severity: "ok" | "warn" | "critical";
  headline: string;
  explanation: string;
  actions: AdviceCard[];
  nodes: NodeStatus[];
  services?: ServiceCheck[];
  system_info?: Record<string, string>;
  generated_at: string;
  plain_report: string;
}

export interface SiteTestResult {
  domain: string;
  pac_route: "PROXY" | "DIRECT";
  status: "ok" | "blocked" | "timeout" | "error";
  latency_ms: number;
  summary: string;
  suggest_add: boolean;
  already_proxy: boolean;
}

export interface SiteDepsResult {
  domain: string;
  pac_route: "PROXY" | "DIRECT";
  status: "ok" | "blocked" | "timeout" | "error";
  latency_ms: number;
  summary: string;
  already_proxy: boolean;
  suggest_add: boolean;
  companion_domains: string[];
  all_to_add: string[];
}

export interface LegacyMigrationPreview {
  found: boolean;
  key_detected: boolean;
  custom_domains: string[];
  source_dir?: string;
  note: string;
}

export interface SettingsPatch {
  theme?: string;
  profile?: string;
  sticky_region?: string;
  fail_closed_region?: boolean;
  apply_system_proxy?: boolean;
  autostart?: boolean;
}

interface WailsAppBindings {
  GetStatus(): Promise<StatusDTO>;
  Connect(): Promise<StatusDTO>;
  Disconnect(): Promise<StatusDTO>;
  SetMode(mode: string, fullTUN: boolean): Promise<StatusDTO>;
  SetProfile(profile: string): Promise<StatusDTO>;
  SetStickyRegion(region: string): Promise<StatusDTO>;
  StartOAuthWindow(): Promise<StatusDTO>;
  StopOAuthWindow(): Promise<StatusDTO>;
  LaunchCleanOAuthBrowser(): Promise<StatusDTO>;
  GetConfig(): Promise<PublicConfigDTO>;
  UpdateSettings(patch: SettingsPatch): Promise<PublicConfigDTO>;
  GetDomains(): Promise<DomainsDTO>;
  AddCustomDomain(domain: string): Promise<DomainsDTO>;
  AddCustomDomainsBatch(domains: string[]): Promise<DomainsDTO>;
  RemoveCustomDomain(domain: string): Promise<DomainsDTO>;
  RunDiagnostics(): Promise<CausalReport>;
  AutoFix(): Promise<CausalReport>;
  OpenTelegramProxy(): Promise<void>;
  TestSite(target: string): Promise<SiteTestResult>;
  DiscoverSiteDeps(target: string): Promise<SiteDepsResult>;
  GetLegacyMigrationPreview(): Promise<LegacyMigrationPreview>;
  GetPACPreview(): Promise<string>;
}

declare global {
  interface Window {
    go?: {
      main?: {
        App?: WailsAppBindings;
      };
    };
  }
}

const KNOWN_DEPS: Record<string, string[]> = {
  "perplexity.ai": ["api.perplexity.ai", "pplx-res.cloudinary.com", "challenges.cloudflare.com"],
  "claude.ai": ["api.anthropic.com", "statsig.anthropic.com", "challenges.cloudflare.com"],
  "chatgpt.com": ["auth.openai.com", "auth0.openai.com", "cdn.oaistatic.com", "challenges.cloudflare.com"],
  "notion.so": ["api.notion.com", "msgstore.www.notion.so", "s3-us-west-2.amazonaws.com"],
  "linear.app": ["api.linear.app", "uploads.linear.app", "accounts.google.com"],
};

const mockState = {
  connected: false,
  mode: "pac" as "pac" | "tun",
  fullTUN: false,
  profile: "auto" as "auto" | "stealth" | "ip-bypass",
  stickyRegion: "auto",
  failClosedRegion: true,
  applySystemProxy: true,
  theme: "system" as "system" | "light" | "dark",
  oauthUntilMs: 0,
  cleanBrowserNote: "",
  customDomains: ["perplexity.ai"],
  logs: [
    {
      time: "10:35:00",
      level: "INFO",
      msg: "Движок Go PWP-5 готов к подключению",
      detail: "Smart PAC :17900 · полностью бесплатно для AI и разработки",
    },
  ] as LogDTO[],
};

function pushMockLog(level: string, msg: string, detail?: string) {
  mockState.logs.push({
    time: new Date().toLocaleTimeString("ru-RU"),
    level,
    msg,
    detail,
  });
  if (mockState.logs.length > 20) mockState.logs.shift();
}

function makeMockStatus(): StatusDTO {
  const now = Date.now();
  const rem = mockState.oauthUntilMs > now ? Math.ceil((mockState.oauthUntilMs - now) / 1000) : 0;
  if (rem === 0) mockState.oauthUntilMs = 0;

  const mockRegions: RegionOptionDTO[] = [
    { code: "auto", label: "Авто", status: "fast", hint: "лучший узел" },
    { code: "NL", label: "Нидерланды", status: "fast", hint: "Phantom-TLS" },
    { code: "AT", label: "Вена (AT)", status: "backup", hint: "резерв · 16КБ" },
  ];
  const activeRegion =
    mockState.stickyRegion === "AT"
      ? "Вена (AT)"
      : "Нидерланды (NL)";
  const tr = !mockState.connected
    ? "Ожидание"
    : mockState.stickyRegion === "AT"
    ? "PWP-5/hydra-16"
    : mockState.profile === "stealth"
    ? "PWP-5/hydra-16"
    : "PWP-5/phantom-tls";

  return {
    state: mockState.connected ? "connected" : "disconnected",
    mode: mockState.mode,
    full_tun: mockState.mode === "tun" && mockState.fullTUN,
    profile: mockState.profile,
    sticky_region: mockState.stickyRegion,
    active_region: activeRegion,
    available_regions: mockRegions,
    active_node: mockState.connected ? `Node-${mockState.stickyRegion === "AT" ? "AT" : "NL"}-Primary` : "",
    fail_closed_region: mockState.failClosedRegion,
    device_id_masked: "dev-8a4c1f09",
    active_transport: tr,
    rtt_ms: mockState.connected ? 36 : 0,
    uptime_sec: mockState.connected ? 19 : 0,
    bytes_tx: mockState.connected ? 420 * 1024 : 0,
    bytes_rx: mockState.connected ? 2850 * 1024 : 0,
    pac_url: mockState.connected ? "http://127.0.0.1:17900/proxy.pac" : "",
    http_addr: "127.0.0.1:17900",
    socks5_addr: "127.0.0.1:17898",
    system_proxy_applied: mockState.connected && mockState.applySystemProxy,
    manifest_version: 179606012,
    wintun_status: "%LOCALAPPDATA%\\PixelTunnel_v4 (wintun.dll, только при включении TUN)",
    oauth_active: rem > 0,
    oauth_remaining_sec: rem,
    oauth_hosts_count: 10,
    clean_browser_cmd: 'msedge.exe --proxy-server="http://127.0.0.1:17900" --disable-quic --user-data-dir="%LOCALAPPDATA%\\PixelTunnel_v4\\oauth_profile" https://accounts.google.com',
    clean_browser_note: mockState.cleanBrowserNote,
    recent_logs: [...mockState.logs],
  };
}

function makeMockConfig(): PublicConfigDTO {
  return {
    mode: mockState.mode,
    full_tun: mockState.mode === "tun" && mockState.fullTUN,
    profile: mockState.profile,
    sticky_region: mockState.stickyRegion,
    fail_closed_region: mockState.failClosedRegion,
    device_id_masked: "dev-8a4c1f09",
    pac_port: 17900,
    http_proxy_port: 17900,
    socks_port: 17898,
    apply_system_proxy: mockState.applySystemProxy,
    autostart: false,
    theme: mockState.theme,
    config_path: "%LOCALAPPDATA%\\PixelTunnel_v4\\config.json",
  };
}

function goApp(): WailsAppBindings | undefined {
  return window.go?.main?.App;
}

export const bridge = {
  isNative(): boolean {
    return Boolean(goApp());
  },
  async getStatus(): Promise<StatusDTO> {
    const app = goApp();
    if (app) return app.GetStatus();
    return makeMockStatus();
  },
  async connect(): Promise<StatusDTO> {
    const app = goApp();
    if (app) return app.Connect();
    mockState.connected = true;
    pushMockLog("INFO", "Обход запущен (PWP-5 Core)", "HTTP/PAC :17900 · SOCKS5 :17898");
    return makeMockStatus();
  },
  async disconnect(): Promise<StatusDTO> {
    const app = goApp();
    if (app) return app.Disconnect();
    mockState.connected = false;
    mockState.oauthUntilMs = 0;
    pushMockLog("INFO", "Обход и системный PAC остановлены");
    return makeMockStatus();
  },
  async setMode(mode: string, fullTUN: boolean): Promise<StatusDTO> {
    const app = goApp();
    if (app) return app.SetMode(mode, fullTUN);
    mockState.mode = mode === "tun" ? "tun" : "pac";
    mockState.fullTUN = mockState.mode === "tun" && fullTUN;
    return makeMockStatus();
  },
  async setStickyRegion(region: string): Promise<StatusDTO> {
    const app = goApp();
    if (app) return app.SetStickyRegion(region);
    const up = region.trim().toUpperCase();
    mockState.stickyRegion = /^[A-Z]{2}$/.test(up) ? up : "auto";
    pushMockLog("INFO", `Регион-якорь -> ${mockState.stickyRegion}`);
    return makeMockStatus();
  },
  async startOAuthWindow(): Promise<StatusDTO> {
    const app = goApp();
    if (app) return app.StartOAuthWindow();
    mockState.oauthUntilMs = Date.now() + 180_000;
    pushMockLog("INFO", "Окно «Чистый OAuth 3 мин» активно", "10 хостов OAuth/Turnstile · 1 страна");
    return makeMockStatus();
  },
  async stopOAuthWindow(): Promise<StatusDTO> {
    const app = goApp();
    if (app) return app.StopOAuthWindow();
    mockState.oauthUntilMs = 0;
    mockState.cleanBrowserNote = "";
    pushMockLog("INFO", "Окно «Чистый OAuth» закрыто");
    return makeMockStatus();
  },
  async launchCleanOAuthBrowser(): Promise<StatusDTO> {
    const app = goApp();
    if (app) return app.LaunchCleanOAuthBrowser();
    if (mockState.oauthUntilMs <= Date.now()) {
      mockState.oauthUntilMs = Date.now() + 180_000;
    }
    mockState.cleanBrowserNote = "Открыто чистое окно Edge (--disable-quic, профиль oauth_profile) через :17900.";
    pushMockLog("INFO", "Запущено чистое окно OAuth (--disable-quic)");
    return makeMockStatus();
  },
  async getConfig(): Promise<PublicConfigDTO> {
    const app = goApp();
    if (app) return app.GetConfig();
    return makeMockConfig();
  },
  async updateSettings(patch: SettingsPatch): Promise<PublicConfigDTO> {
    const app = goApp();
    if (app) return app.UpdateSettings(patch);
    if (patch.theme === "light" || patch.theme === "dark" || patch.theme === "system") {
      mockState.theme = patch.theme;
    }
    if (patch.profile === "auto" || patch.profile === "stealth" || patch.profile === "ip-bypass") {
      mockState.profile = patch.profile;
    }
    if (typeof patch.fail_closed_region === "boolean") {
      mockState.failClosedRegion = patch.fail_closed_region;
    }
    if (typeof patch.apply_system_proxy === "boolean") {
      mockState.applySystemProxy = patch.apply_system_proxy;
    }
    return makeMockConfig();
  },
  async getDomains(): Promise<DomainsDTO> {
    const app = goApp();
    if (app) return app.GetDomains();
    return {
      custom_domains: [...mockState.customDomains],
      builtin_count: 68,
      direct_count: 17,
    };
  },
  async addCustomDomain(domain: string): Promise<DomainsDTO> {
    const app = goApp();
    if (app) return app.AddCustomDomain(domain);
    const clean = domain.trim().toLowerCase();
    if (clean && !mockState.customDomains.includes(clean)) {
      mockState.customDomains.push(clean);
    }
    return this.getDomains();
  },
  async addCustomDomainsBatch(domains: string[]): Promise<DomainsDTO> {
    const app = goApp();
    if (app) return app.AddCustomDomainsBatch(domains);
    for (const d of domains) {
      const clean = d.trim().toLowerCase();
      if (clean && !mockState.customDomains.includes(clean)) {
        mockState.customDomains.push(clean);
      }
    }
    return this.getDomains();
  },
  async removeCustomDomain(domain: string): Promise<DomainsDTO> {
    const app = goApp();
    if (app) return app.RemoveCustomDomain(domain);
    mockState.customDomains = mockState.customDomains.filter((d) => d !== domain);
    return this.getDomains();
  },
  async runDiagnostics(): Promise<CausalReport> {
    const app = goApp();
    if (app) return app.RunDiagnostics();
    return {
      root_cause_id: "OK_HEALTHY",
      severity: "ok",
      headline: "Все ключевые узлы работают штатно",
      explanation: "Smart PAC и PWP-5 активны, конфликтов маршрутизации нет, Sticky Region удерживает стабильный выход.",
      actions: [],
      nodes: [
        { id: "net", label: "Сеть", state: "ok", latency_ms: 14, summary: "14 мс" },
        { id: "transport", label: "PWP-5", state: mockState.connected ? "ok" : "idle", latency_ms: 0, summary: mockState.connected ? "PWP-5/direct" : "Ожидание" },
        { id: "pac", label: "PAC", state: mockState.connected ? "ok" : "idle", latency_ms: 2, summary: mockState.connected ? ":17900 OK" : "Выкл" },
        { id: "hygiene", label: "Антибан / ОС", state: "ok", latency_ms: 0, summary: "Чисто" },
        { id: "ai", label: "AI API", state: "ok", latency_ms: 42, summary: "42 мс" },
      ],
      services: [
        { name: "Antigravity", host: "cloudcode-pa.googleapis.com", ok: true, status: 200, latency_ms: 41, detail: "HTTP 200" },
        { name: "Gemini API", host: "generativelanguage.googleapis.com", ok: true, status: 200, latency_ms: 42, detail: "HTTP 200" },
        { name: "Claude", host: "claude.ai", ok: true, status: 200, latency_ms: 56, detail: "HTTP 200" },
        { name: "Telegram", host: "telegram.org", ok: true, status: 200, latency_ms: 38, detail: "HTTP 200" },
      ],
      system_info: {
        pac_registry: mockState.connected ? "http://127.0.0.1:17900/proxy.pac" : "не задан",
        ag_ls_proxy: mockState.connected ? "http://127.0.0.1:17900" : "не задан",
        ports: mockState.connected ? "HTTP :17900 / SOCKS5 :17898" : "не активны",
        mode: mockState.mode,
        external_desync: "нет",
      },
      generated_at: new Date().toLocaleTimeString("ru-RU"),
      plain_report: "PIXELTUNNEL v4 DIAGNOSTICS 3.0 (ZERO-TELEMETRY) -> OK_HEALTHY",
    };
  },
  async autoFix(): Promise<CausalReport> {
    const app = goApp();
    if (app) return app.AutoFix();
    mockState.connected = true;
    mockState.mode = "pac";
    mockState.applySystemProxy = true;
    pushMockLog("INFO", "Автопочинка выполнена", "Smart PAC и системный прокси переприменены");
    return this.runDiagnostics();
  },
  async openTelegramProxy(): Promise<void> {
    const app = goApp();
    if (app) {
      await app.OpenTelegramProxy();
      return;
    }
    pushMockLog("INFO", "Открыт профиль SOCKS5 для Telegram", "127.0.0.1:17898");
  },
  async testSite(target: string): Promise<SiteTestResult> {
    const app = goApp();
    if (app) return app.TestSite(target);
    const clean = target.trim().toLowerCase().replace(/^https?:\/\//, "").split("/")[0];
    const inProxy = mockState.customDomains.includes(clean) || clean === "claude.ai";
    return {
      domain: clean,
      pac_route: inProxy ? "PROXY" : "DIRECT",
      status: "ok",
      latency_ms: 24,
      summary: inProxy ? "Домен уже в обходе (Smart PAC -> PROXY)." : "Маршрут DIRECT; можно добавить в мои домены.",
      suggest_add: !inProxy,
      already_proxy: inProxy,
    };
  },
  async discoverSiteDeps(target: string): Promise<SiteDepsResult> {
    const app = goApp();
    if (app) return app.DiscoverSiteDeps(target);
    const clean = target.trim().toLowerCase().replace(/^https?:\/\//, "").split("/")[0];
    const companions = KNOWN_DEPS[clean] ?? [`api.${clean}`, `auth.${clean}`, `cdn.${clean}`];
    const already = mockState.customDomains.includes(clean);
    const allToAdd = [already ? null : clean, ...companions.filter((c) => !mockState.customDomains.includes(c))].filter(Boolean) as string[];
    return {
      domain: clean,
      pac_route: already ? "PROXY" : "DIRECT",
      status: "ok",
      latency_ms: 22,
      summary: `Найдены связанные auth/API/CDN домены для ${clean} (${companions.length} шт.).`,
      already_proxy: already,
      suggest_add: allToAdd.length > 0,
      companion_domains: companions,
      all_to_add: allToAdd,
    };
  },
  async getLegacyMigrationPreview(): Promise<LegacyMigrationPreview> {
    const app = goApp();
    if (app) return app.GetLegacyMigrationPreview();
    return {
      found: false,
      key_detected: false,
      custom_domains: [],
      note: "Локальный профиль v3.1.0 на этом ПК не найден или чистая установка.",
    };
  },
};
