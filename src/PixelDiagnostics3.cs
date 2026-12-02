using System;
using System.Collections.Generic;
using System.Globalization;
using System.Text;

namespace PixelTunnel
{
    public enum DiagSeverity
    {
        Ok,
        Info,
        Warn,
        Error
    }

    public enum RepairOutcome
    {
        NoOp,
        Fixed,
        NeedsAdmin,
        SkippedActiveStream,
        Failed
    }

    public sealed class DiagStepResult
    {
        public string StepId = "";
        public RepairOutcome Outcome = RepairOutcome.NoOp;
        public string SummaryRu = "";
        public List<string> TouchedCheckIds = new List<string>();
    }

    public sealed class DiagAdviceCard
    {
        public string AdviceId = "";
        public string TitleRu = "";
        public List<string> StepsRu = new List<string>();
        public string ActionId = "";
        public string ActionTextRu = "";
        public bool IsWarning = true;
    }

    public sealed class DiagSecondaryCause
    {
        public string CauseId = "";
        public DiagSeverity Severity = DiagSeverity.Warn;
        public string TitleRu = "";
        public string ActionId = "";
        public string ActionTextRu = "";
    }

    public sealed class DiagSignalSnapshot
    {
        public bool TunnelRunning;
        public bool UsingGoEngine;
        public bool IsConnected;
        public bool IsAdmin;
        public bool GoIsElevated;
        public bool IsProAccess;
        public bool OptAntigravity = true;
        public bool OptMcpTerminal = true;
        public bool OptMedia;
        public bool OptSocialWeb;
        public bool OptTunMode;
        public bool UseSmartPacMode = true;
        public bool ActiveStreamFlowing;

        public bool DirectYaOk;
        public bool DnsPingOk;
        public bool DeadPixelProxy;
        public bool StaleAutoConfig;
        public bool ForeignDeadProxy;
        public List<string> DeadUserEnvProxies = new List<string>();
        public List<string> DeadMachineEnvProxies = new List<string>();

        public bool WinHttpAutoProxyDisabled;
        public bool SmartPacReachable = true;
        public bool ClockProbeSucceeded;
        public long ClockSkewSec;
        public string SslMitmProduct = "";
        public bool GoUtlsMitmDetected;
        public string GoUtlsMitmDetail = "";
        public bool FirewallBlockedEngine;
        public string FirewallBlockDetail = "";

        public int PoisonedHostsCount;
        public bool DohAvailable = true;
        public bool DohSinkhole;

        public string ForeignDefaultTun = "";
        public string CoexistingTun = "";
        public string ExternalDesyncTool = "";
        public string GoTunStatus = "";
        public string GoTunLastError = "";
        public bool GoTunActive;
        public bool ProksiFiRunning;
        public bool PortRelocationNeeded;
        public bool ManifestLoaded = true;
        public int ManifestVersion;
        public string GoEngineFallbackReason = "";

        public bool IsForeignKey;
        public string LicenseError = "";
        public int DevicesUsed;
        public int DevicesMax;

        public bool DiagMatrixAvailable;
        public string DiagMatrixClassification = "UNKNOWN";
        public bool DiagMatrixAllTcpZero;
        public bool DiagMatrixAnyTcp;
        public long Pwp5Handshakes;
        public long Pwp5OldestUnackedMs;
        public long Pwp5RxOooGapMs;
        public bool AntiFreezeOk = true;

        public bool ChannelsAllHealthy;
        public bool AgChannelOk;
        public bool GemChannelOk;
        public bool AiStudioChannelOk;
        public bool OAuthChannelOk;
        public bool YtChannelOk;
        public bool DcChannelOk;

        public bool AgEnvHealthy = true;
        public bool StaleAgProcess;
        public bool StaleLsProcess;
        public bool LsNeedsPatch;
        public int McpServersNeedingHeal;
        public bool McpStalePort;
        public string NodeVersion = "";
        public bool NodeNeedsUpgrade;
        public int IdeLeakedSockets;
        public string IdeLogSignal = "";
    }

    public sealed class DiagRootCauseReport
    {
        public string PrimaryCauseId = "CAUSE_HEALTHY";
        public DiagSeverity Severity = DiagSeverity.Ok;
        public int ConfidencePct = 100;
        public string TitleRu = "";
        public string ExplanationRu = "";
        public bool CanAutoFix;
        public bool RequiresAdmin;
        public string FixActionId = "";
        public string FixButtonText = "";
        public List<DiagSecondaryCause> SecondaryCauses = new List<DiagSecondaryCause>();
        public List<DiagAdviceCard> AdviceCards = new List<DiagAdviceCard>();
        public HashSet<string> SuppressedCheckIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        public Dictionary<string, string> SuppressedReasons = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
    }

    public sealed class DiagSiteTestResult
    {
        public bool Ok;
        public string Domain = "";
        public string FinalHost = "";
        public string PacRoute = "";
        public string PacRule = "";
        public string PacRole = "";
        public bool TunActive;
        public bool DohOk;
        public List<string> DohIps = new List<string>();
        public bool DirectOk;
        public int DirectStatus;
        public long DirectMs;
        public string DirectErr = "";
        public bool ProxyOk;
        public int ProxyStatus;
        public long ProxyMs;
        public string ProxyErr = "";
        public bool TunnelOk;
        public int TunnelStatus;
        public long TunnelMs;
        public string TunnelErr = "";
        public List<string> Deps = new List<string>();
        public string VerdictCode = "";
        public string VerdictRu = "";
        public bool CanAddToTunnel;

        public static DiagSiteTestResult ParseDiagSiteTestJson(string rawJson)
        {
            return DiagSiteTestParser.ParseDiagSiteTestJson(rawJson);
        }
    }

    public sealed class DiagXrayFastResult
    {
        public bool Available;
        public bool Ok;
        public long DurationMs;
        public string Overall = "";
        public bool HostsBlocked;
        public List<string> HostsEntries = new List<string>();
        public bool DohOk = true;
        public bool DnsSinkhole;
        public string DohUpstream = "";
        public string ResolvedIp = "";
        public string IspSummary = "";
        public bool UtlsMitmDetected;
        public string UtlsMitmIssuer = "";
        public bool SpkiPinOk = true;
        public string UtlsSummary = "";
        public int LeakedSocketsCount;
        public string IdeSocketsSummary = "";
        public int AntigravityLsFound;
        public int AntigravityLsVerified;
        public int AntigravityLsUnpatched;
        public string AiPulseSummary = "";
        public bool TunEnabled;
        public bool TunActive;
        public string TunStatus = "";
        public string TunLastError = "";
    }

    public sealed class DiagMcpInspectResult
    {
        public bool Available;
        public bool Ok;
        public int ConfigsScanned;
        public int ServersNeedingHeal;
        public List<string> StalePortConfigs = new List<string>();
        public List<string> Paths = new List<string>();
        public string NodeVersion = "";
        public bool NodeSupportsEnvProxy = true;
        public bool NodeNeedsUpgrade;
        public string NodeWarning = "";
    }

    public sealed class DiagTiersInspectResult
    {
        public bool Available;
        public bool Ok;
        public bool ScanDetected;
        public string ScanLogFile = "";
        public string ScanMatchToken = "";
    }

    public static class DiagAdvicePlaybook
    {
        public static DiagAdviceCard BuildAdminAdvice(string reasonRu)
        {
            var card = new DiagAdviceCard();
            card.AdviceId = "advice_admin";
            card.TitleRu = "Требуются права Администратора Windows";
            card.IsWarning = true;
            card.ActionId = "elevate_admin";
            card.ActionTextRu = "Запустить от Администратора";
            if (!string.IsNullOrEmpty(reasonRu))
            {
                card.StepsRu.Add("Причина: " + reasonRu);
            }
            card.StepsRu.Add("1. Нажмите кнопку «Запустить от Администратора» (или закройте программу и выберите ПКМ по ярлыку → «Запуск от имени администратора»).");
            card.StepsRu.Add("2. Нажмите «Да» в окне контроля учётных записей Windows.");
            card.StepsRu.Add("3. Автоматический ремонт сразу завершит очистку системных настроек. Без прав администратора браузер и IDE продолжают работать через локальный шлюз.");
            return card;
        }

        public static DiagAdviceCard BuildForeignVpnAdvice(string adapterName, bool offerSafeMode)
        {
            var card = new DiagAdviceCard();
            card.AdviceId = "advice_foreign_vpn";
            string cleanName = string.IsNullOrEmpty(adapterName) ? "сторонний VPN" : adapterName;
            card.TitleRu = "Обнаружен другой VPN (" + cleanName + ")";
            card.IsWarning = true;
            card.ActionId = offerSafeMode ? "fix_tun_safe_mode" : "";
            card.ActionTextRu = offerSafeMode ? "Безопасный режим без TUN" : "";
            card.StepsRu.Add("1. Откройте ваш другой VPN (" + cleanName + ") и нажмите «Отключить».");
            card.StepsRu.Add("2. Убедитесь, что его значок в системном трее (возле часов) погас.");
            card.StepsRu.Add("3. Нажмите «Повторить» в PixelTunnel (или используйте безопасный режим — тогда браузер и IDE пойдут через локальный шлюз).");
            return card;
        }

        public static DiagAdviceCard BuildAvMitmAdvice(string avProductName)
        {
            var card = new DiagAdviceCard();
            card.AdviceId = "advice_av_mitm";
            string product = string.IsNullOrEmpty(avProductName) ? "Антивирус" : avProductName;
            card.TitleRu = product + " подменяет защищённые соединения";
            card.IsWarning = true;
            card.ActionId = "";
            card.ActionTextRu = "";

            string low = product.ToLowerInvariant();
            if (low.IndexOf("kaspersky", StringComparison.Ordinal) >= 0)
            {
                card.StepsRu.Add("1. В Kaspersky откройте: Настройка → Настройки безопасности → Настройки сети → Проверка защищённых соединений → Настроить доверенные адреса.");
            }
            else if (low.IndexOf("dr.web", StringComparison.Ordinal) >= 0 || low.IndexOf("doctor web", StringComparison.Ordinal) >= 0)
            {
                card.StepsRu.Add("1. В Dr.Web откройте: SpIDer Gate → Проверка трафика → Исключения (или отключите проверку HTTPS).");
            }
            else if (low.IndexOf("eset", StringComparison.Ordinal) >= 0)
            {
                card.StepsRu.Add("1. В ESET откройте: Настройка → Интернет и электронная почта → Защита доступа в интернет → Фильтрация протоколов SSL/TLS → Исключения.");
            }
            else if (low.IndexOf("avast", StringComparison.Ordinal) >= 0 || low.IndexOf("avg", StringComparison.Ordinal) >= 0)
            {
                card.StepsRu.Add("1. В Avast/AVG откройте: Меню → Настройки → Защита → Основные компоненты → Веб-защита → снимите галочку «Включить сканирование HTTPS».");
            }
            else if (low.IndexOf("adguard", StringComparison.Ordinal) >= 0)
            {
                card.StepsRu.Add("1. В AdGuard откройте: Настройки → Сеть → Фильтрация HTTPS → Исключения.");
            }
            else
            {
                card.StepsRu.Add("1. В настройках вашего антивируса (" + product + ") откройте раздел проверки HTTPS / SSL-трафика.");
            }
            card.StepsRu.Add("2. Добавьте в исключения программы pixelcore-utls-windows-amd64.exe и Antigravity.exe, а также домены *.googleapis.com и *.pixelstore.space.");
            card.StepsRu.Add("3. Перезапустите Antigravity IDE и нажмите «Повторить» в диагностике.");
            return card;
        }

        public static DiagAdviceCard BuildBrowserQuicDohAdvice()
        {
            var card = new DiagAdviceCard();
            card.AdviceId = "advice_quic_doh";
            card.TitleRu = "Если сайт не открывается в браузере (QUIC и Безопасный DNS)";
            card.IsWarning = false;
            card.ActionId = "";
            card.ActionTextRu = "";
            card.StepsRu.Add("1. В Chrome/Edge/Яндекс откройте chrome://flags/#enable-quic (edge://flags/#enable-quic, browser://flags/#enable-quic) → выберите Disabled → Relaunch.");
            card.StepsRu.Add("2. В настройках браузера: Конфиденциальность и безопасность → выключите «Использовать безопасный DNS» (DoH).");
            card.StepsRu.Add("3. Вернитесь на вкладку с сайтом и обновите страницу через Ctrl+F5.");
            return card;
        }

        public static DiagAdviceCard BuildKeyIssueAdvice(string licenseError, bool isForeignKey, int devicesUsed, int devicesMax)
        {
            var card = new DiagAdviceCard();
            card.AdviceId = "advice_key_issue";
            card.IsWarning = true;
            card.ActionId = "open_key";
            card.ActionTextRu = "Открыть «Ключ»";

            string up = (licenseError ?? "").ToUpperInvariant();
            if (isForeignKey)
            {
                card.TitleRu = "Вставлен ключ от другого VPN-сервиса";
                card.StepsRu.Add("1. Нажмите «Открыть «Ключ»» и нажмите «Сбросить FREE» для бесплатного режима.");
                card.StepsRu.Add("2. Либо вставьте ваш ключ формата pwp4://... от PixelTunnel.");
                card.StepsRu.Add("3. После замены ключа нажмите «Подключить».");
            }
            else if (up.IndexOf("DEVICE_LIMIT", StringComparison.Ordinal) >= 0)
            {
                card.TitleRu = string.Format(CultureInfo.InvariantCulture, "Превышен лимит устройств ({0}/{1} ПК)", Math.Max(1, devicesUsed), Math.Max(3, devicesMax));
                card.StepsRu.Add("1. Закройте PixelTunnel на одном из других ПК или подождите 10–15 минут для освобождения слота.");
                card.StepsRu.Add("2. Для временного бесплатного доступа к AI и Telegram нажмите «Открыть «Ключ»» → выберите бесплатный режим.");
                card.StepsRu.Add("3. Или вставьте другой действующий ключ PRO и нажмите «Подключить».");
            }
            else if (up.IndexOf("EXPIRED", StringComparison.Ordinal) >= 0)
            {
                card.TitleRu = "Срок действия PRO-ключа закончился";
                card.StepsRu.Add("1. Нажмите «Открыть «Ключ»» и вставьте продлённый ключ PixelTunnel.");
                card.StepsRu.Add("2. Либо переключитесь на бесплатный доступ (FREE) для работы AI и Telegram.");
                card.StepsRu.Add("3. Затем нажмите «Подключить».");
            }
            else
            {
                card.TitleRu = "Ключ отклонён сервером";
                card.StepsRu.Add("1. Нажмите «Открыть «Ключ»» и проверьте, что строка ключа скопирована целиком без лишних пробелов.");
                card.StepsRu.Add("2. Для немедленной работы AI-редактора можно переключиться на бесплатный режим.");
                card.StepsRu.Add("3. Или вставьте актуальный ключ и повторите подключение.");
            }
            return card;
        }

        public static DiagAdviceCard BuildClockSkewAdvice(long clockSkewSec)
        {
            var card = new DiagAdviceCard();
            card.AdviceId = "advice_clock_skew";
            long absMin = Math.Abs(clockSkewSec) / 60L;
            card.TitleRu = string.Format(CultureInfo.InvariantCulture, "Сбиты системные часы Windows (на {0} мин)", Math.Max(1L, absMin));
            card.IsWarning = true;
            card.ActionId = "elevate_admin";
            card.ActionTextRu = "Синхронизировать от Администратора";
            card.StepsRu.Add("1. Нажмите правой кнопкой мыши по часам в правом нижнем углу Windows → «Настройка даты и времени».");
            card.StepsRu.Add("2. Включите «Устанавливать время автоматически» и нажмите «Синхронизировать».");
            card.StepsRu.Add("3. После синхронизации нажмите «Повторить» — защищённые соединения сразу заработают.");
            return card;
        }

        public static DiagAdviceCard BuildNodeUpgradeAdvice(string nodeVersion)
        {
            var card = new DiagAdviceCard();
            card.AdviceId = "advice_node_upgrade";
            string ver = string.IsNullOrEmpty(nodeVersion) ? "устаревшая версия" : ("v" + nodeVersion);
            card.TitleRu = "Обнаружен старый Node.js (" + ver + ") для MCP-инструментов";
            card.IsWarning = false;
            card.ActionId = "";
            card.ActionTextRu = "";
            card.StepsRu.Add("1. Для встроенной поддержки прокси (NODE_USE_ENV_PROXY) в MCP требуется Node.js 22.15 или новее.");
            card.StepsRu.Add("2. Скачайте актуальный LTS-установщик с официального сайта nodejs.org и установите его.");
            card.StepsRu.Add("3. После установки перезапустите Antigravity IDE (или включите TUN-режим от имени Администратора).");
            return card;
        }

        public static DiagAdviceCard BuildIspDohBlockAdvice()
        {
            var card = new DiagAdviceCard();
            card.AdviceId = "advice_isp_doh";
            card.TitleRu = "Провайдер подменяет или блокирует адреса (DNS / hosts)";
            card.IsWarning = true;
            card.ActionId = "";
            card.ActionTextRu = "";
            card.StepsRu.Add("1. Нажмите «Починить всё», чтобы очистить системный кэш DNS и файл hosts.");
            card.StepsRu.Add("2. В браузере временно выключите «Безопасный DNS (DoH)», если он перенаправляет запросы на заблокированный сервер.");
            card.StepsRu.Add("3. Если проблема сохраняется — проверьте подключение через мобильный интернет или другую Wi-Fi сеть.");
            return card;
        }
    }

    public static class DiagCausalityEngine
    {
        public static DiagRootCauseReport Evaluate(DiagSignalSnapshot s)
        {
            if (s == null) s = new DiagSignalSnapshot();
            var rep = new DiagRootCauseReport();

            bool channelsNeeded = s.TunnelRunning && s.IsConnected;
            bool channelsBroken = channelsNeeded && !s.ChannelsAllHealthy;
            bool overloadOnly =
                s.ChannelsAllHealthy &&
                string.Equals(s.IdeLogSignal, "overload_503_429", StringComparison.OrdinalIgnoreCase) &&
                s.AgEnvHealthy &&
                !s.StaleAgProcess &&
                !s.StaleLsProcess &&
                !s.LsNeedsPatch &&
                s.McpServersNeedingHeal == 0 &&
                !s.McpStalePort &&
                s.IdeLeakedSockets == 0;

            // Level 1: CAUSE_KEY_INVALID (99%)
            if (s.IsForeignKey || !string.IsNullOrEmpty(s.LicenseError))
            {
                rep.PrimaryCauseId = "CAUSE_KEY_INVALID";
                rep.Severity = DiagSeverity.Error;
                rep.ConfidencePct = 99;
                rep.CanAutoFix = false;
                rep.FixActionId = "open_key";
                rep.FixButtonText = "Открыть «Ключ»";

                string upErr = (s.LicenseError ?? "").ToUpperInvariant();
                if (s.IsForeignKey)
                {
                    rep.TitleRu = "Вставлен ключ от другого VPN";
                    rep.ExplanationRu = "Этот ключ не подходит для PixelTunnel. Вставьте ключ PixelTunnel или переключитесь на бесплатный режим.";
                }
                else if (upErr.IndexOf("DEVICE_LIMIT", StringComparison.Ordinal) >= 0)
                {
                    rep.TitleRu = "Превышен лимит устройств по ключу";
                    rep.ExplanationRu = "Закройте программу на другом ПК или переключитесь на бесплатный режим в разделе «Ключ».";
                }
                else if (upErr.IndexOf("EXPIRED", StringComparison.Ordinal) >= 0)
                {
                    rep.TitleRu = "Срок действия ключа истёк";
                    rep.ExplanationRu = "Продлите ключ или переключитесь на бесплатный режим в разделе «Ключ».";
                }
                else
                {
                    rep.TitleRu = "Сервер отклонил текущий ключ";
                    rep.ExplanationRu = "Проверьте правильность ключа в разделе «Ключ» или включите бесплатный доступ.";
                }

                SuppressCheck(rep, "channels", "следствие проблемы с ключом");
                AddAdviceCapped(rep, DiagAdvicePlaybook.BuildKeyIssueAdvice(s.LicenseError, s.IsForeignKey, s.DevicesUsed, s.DevicesMax));
            }
            // Level 2: CAUSE_CLOCK_SKEW (95%)
            else if (s.ClockProbeSucceeded && Math.Abs(s.ClockSkewSec) >= 180L &&
                     (!s.ChannelsAllHealthy || !s.TunnelRunning || !string.IsNullOrEmpty(s.IdeLogSignal)))
            {
                rep.PrimaryCauseId = "CAUSE_CLOCK_SKEW";
                rep.Severity = DiagSeverity.Error;
                rep.ConfidencePct = 95;
                rep.TitleRu = "На компьютере сильно сбиты дата и время";
                rep.ExplanationRu = "Из-за расхождения часов Windows защищённые соединения (TLS/HTTPS) с серверами не проходят проверку подлинности.";
                rep.CanAutoFix = s.IsAdmin;
                rep.RequiresAdmin = !s.IsAdmin;
                rep.FixActionId = s.IsAdmin ? "repair_all" : "elevate_admin";
                rep.FixButtonText = s.IsAdmin ? "Починить всё" : "Запустить от Администратора";

                SuppressCheck(rep, "channels", "следствие сбоя часов ПК");
                if (!s.IsAdmin)
                {
                    AddAdviceCapped(rep, DiagAdvicePlaybook.BuildClockSkewAdvice(s.ClockSkewSec));
                }
            }
            // Level 3: CAUSE_LOCAL_PROXY_HIJACK (95%)
            else if (s.DeadPixelProxy || s.StaleAutoConfig ||
                     s.DeadUserEnvProxies.Count > 0 || s.DeadMachineEnvProxies.Count > 0 ||
                     s.ProksiFiRunning || s.ForeignDeadProxy)
            {
                rep.PrimaryCauseId = "CAUSE_LOCAL_PROXY_HIJACK";
                rep.Severity = DiagSeverity.Error;
                rep.ConfidencePct = 95;

                bool onlyNeedsAdminFixes =
                    !s.DeadPixelProxy && !s.StaleAutoConfig && s.DeadUserEnvProxies.Count == 0 &&
                    ((s.DeadMachineEnvProxies.Count > 0 || s.ProksiFiRunning) && !s.IsAdmin);
                bool onlyForeignDead =
                    !s.DeadPixelProxy && !s.StaleAutoConfig && s.DeadUserEnvProxies.Count == 0 &&
                    s.DeadMachineEnvProxies.Count == 0 && !s.ProksiFiRunning && s.ForeignDeadProxy;

                if (s.ProksiFiRunning)
                {
                    rep.TitleRu = "Мешает сторонняя программа ProksiFi";
                    rep.ExplanationRu = "Служба ProksiFi перехватывает локальный сетевой трафик и блокирует работу шлюза.";
                }
                else if (s.ForeignDeadProxy)
                {
                    rep.TitleRu = "Мешает старый неработающий прокси другой программы";
                    rep.ExplanationRu = "В настройках Windows остался зависший прокси другого VPN, который не отвечает.";
                }
                else
                {
                    rep.TitleRu = "В Windows остался зависший старый прокси";
                    rep.ExplanationRu = "Неработающие настройки прокси блокируют выход в интернет для браузеров и AI-редактора.";
                }

                if (onlyNeedsAdminFixes)
                {
                    rep.CanAutoFix = false;
                    rep.RequiresAdmin = true;
                    rep.FixActionId = "elevate_admin";
                    rep.FixButtonText = "Запустить от Администратора";
                    AddAdviceCapped(rep, DiagAdvicePlaybook.BuildAdminAdvice("очистка системных переменных или остановка службы ProksiFi требует прав Администратора."));
                }
                else if (onlyForeignDead)
                {
                    rep.CanAutoFix = false;
                    rep.FixActionId = "";
                    rep.FixButtonText = "";
                }
                else
                {
                    rep.CanAutoFix = true;
                    rep.RequiresAdmin = (s.DeadMachineEnvProxies.Count > 0 && !s.IsAdmin);
                    rep.FixActionId = "repair_all";
                    rep.FixButtonText = "Починить всё";
                    if (rep.RequiresAdmin)
                    {
                        AddAdviceCapped(rep, DiagAdvicePlaybook.BuildAdminAdvice("системные переменные Machine-уровня можно удалить только с правами Администратора."));
                    }
                }

                SuppressCheck(rep, "channels", "следствие сбойного системного прокси");
                if (!s.AgEnvHealthy || s.IdeLeakedSockets > 0)
                {
                    SuppressCheck(rep, "ide_check", "следствие сбойного системного прокси");
                }
            }
            // Level 4: CAUSE_AV_MITM (92%)
            else if (!string.IsNullOrEmpty(s.SslMitmProduct) || s.GoUtlsMitmDetected)
            {
                rep.PrimaryCauseId = "CAUSE_AV_MITM";
                rep.Severity = DiagSeverity.Warn;
                rep.ConfidencePct = 92;
                string avName = !string.IsNullOrEmpty(s.SslMitmProduct)
                    ? s.SslMitmProduct
                    : (!string.IsNullOrEmpty(s.GoUtlsMitmDetail) ? s.GoUtlsMitmDetail : "Антивирус");
                rep.TitleRu = "Антивирус (" + avName + ") перехватывает защищённый трафик";
                rep.ExplanationRu = "Из-за подмены HTTPS-сертификатов антивирусом AI-редактор и Node/MCP теряют доверие к серверу.";
                rep.CanAutoFix = false;
                rep.FixActionId = "";
                rep.FixButtonText = "";

                SuppressCheck(rep, "channels", "следствие перехвата HTTPS антивирусом");
                SuppressCheck(rep, "ide_check", "следствие перехвата HTTPS антивирусом");
                AddAdviceCapped(rep, DiagAdvicePlaybook.BuildAvMitmAdvice(avName));
            }
            // Level 5: CAUSE_FIREWALL_BLOCK (88%)
            else if (s.DirectYaOk && s.TunnelRunning &&
                     (s.FirewallBlockedEngine || (s.DiagMatrixAvailable && s.DiagMatrixAllTcpZero && s.Pwp5Handshakes == 0)))
            {
                rep.PrimaryCauseId = "CAUSE_FIREWALL_BLOCK";
                rep.Severity = DiagSeverity.Error;
                rep.ConfidencePct = 88;
                rep.TitleRu = "Брандмауэр Windows блокирует выход ядра в сеть";
                rep.ExplanationRu = "Прямой интернет есть, но защищённый модуль PixelTunnel не может установить ни одного исходящего подключения.";
                rep.CanAutoFix = s.IsAdmin;
                rep.RequiresAdmin = !s.IsAdmin;
                rep.FixActionId = s.IsAdmin ? "repair_all" : "elevate_admin";
                rep.FixButtonText = s.IsAdmin ? "Починить всё" : "Запустить от Администратора";

                SuppressCheck(rep, "channels", "следствие блокировки Брандмауэром Windows");
                if (!s.IsAdmin)
                {
                    AddAdviceCapped(rep, DiagAdvicePlaybook.BuildAdminAdvice("добавление правила разрешения в Брандмауэре Windows требует прав Администратора."));
                }
            }
            // Level 6: CAUSE_NO_INTERNET (92%)
            else if (!s.DirectYaOk && !s.DnsPingOk && !s.DeadPixelProxy &&
                     s.DeadUserEnvProxies.Count == 0 && s.DeadMachineEnvProxies.Count == 0 && !s.DiagMatrixAnyTcp)
            {
                rep.PrimaryCauseId = "CAUSE_NO_INTERNET";
                rep.Severity = DiagSeverity.Error;
                rep.ConfidencePct = 92;
                rep.TitleRu = "На компьютере отсутствует подключение к интернету";
                rep.ExplanationRu = "Не отвечают ни российские сайты, ни DNS-серверы. Проверьте Wi-Fi, сетевой кабель или баланс у провайдера.";
                rep.CanAutoFix = false;
                rep.FixActionId = "";
                rep.FixButtonText = "";

                SuppressCheck(rep, "channels", "нет базового подключения к интернету");
                SuppressCheck(rep, "ide_check", "нет базового подключения к интернету");
            }
            // Level 7: CAUSE_HOSTS_OR_DNS_HIJACK (92%)
            else if (s.PoisonedHostsCount > 0 || s.DohSinkhole)
            {
                rep.PrimaryCauseId = "CAUSE_HOSTS_OR_DNS_HIJACK";
                rep.Severity = DiagSeverity.Error;
                rep.ConfidencePct = 92;
                if (s.PoisonedHostsCount > 0)
                {
                    rep.TitleRu = "В системном файле hosts найдены старые блокировки AI-сайтов";
                    rep.ExplanationRu = "Старые записи перенаправляют запросы к AI на мёртвые адреса. Их нужно очистить.";
                    rep.CanAutoFix = s.IsAdmin;
                    rep.RequiresAdmin = !s.IsAdmin;
                    rep.FixActionId = s.IsAdmin ? "repair_all" : "elevate_admin";
                    rep.FixButtonText = s.IsAdmin ? "Починить всё" : "Запустить от Администратора";
                    if (!s.IsAdmin)
                    {
                        AddAdviceCapped(rep, DiagAdvicePlaybook.BuildAdminAdvice("редактирование системного файла C:\\Windows\\System32\\drivers\\etc\\hosts требует прав Администратора."));
                    }
                }
                else
                {
                    rep.TitleRu = "Провайдер подменяет DNS-ответы для защищённых доменов";
                    rep.ExplanationRu = "Обнаружена подмена IP-адресов (DNS sinkhole) на канале провайдера.";
                    rep.CanAutoFix = true;
                    rep.FixActionId = "repair_all";
                    rep.FixButtonText = "Починить всё";
                    AddAdviceCapped(rep, DiagAdvicePlaybook.BuildIspDohBlockAdvice());
                }
                SuppressCheck(rep, "channels", "следствие подмены адресов в hosts/DNS");
            }
            // Level 8: CAUSE_FOREIGN_VPN_TUN (90%)
            else if (!string.IsNullOrEmpty(s.ForeignDefaultTun))
            {
                rep.PrimaryCauseId = "CAUSE_FOREIGN_VPN_TUN";
                rep.Severity = DiagSeverity.Warn;
                rep.ConfidencePct = 90;
                rep.TitleRu = "Включён другой VPN (" + s.ForeignDefaultTun + ")";
                if (s.OptTunMode)
                {
                    rep.ExplanationRu = "Другой VPN перехватывает весь сетевой трафик и конфликтует с защищённым драйвером PixelTunnel.";
                    rep.CanAutoFix = true;
                    rep.FixActionId = "fix_tun_safe_mode";
                    rep.FixButtonText = "Безопасный режим без TUN";
                }
                else
                {
                    rep.ExplanationRu = "Другой VPN перехватывает трафик по умолчанию — локальный шлюз может идти через него с потерей скорости.";
                    rep.CanAutoFix = false;
                    rep.FixActionId = "";
                    rep.FixButtonText = "";
                }
                AddAdviceCapped(rep, DiagAdvicePlaybook.BuildForeignVpnAdvice(s.ForeignDefaultTun, s.OptTunMode));
            }
            // Level 9: CAUSE_WINTUN_OR_WINHTTP (88%)
            else if ((s.OptTunMode && (string.Equals(s.GoTunStatus, "admin_required", StringComparison.OrdinalIgnoreCase) || !s.IsAdmin)) ||
                     (s.WinHttpAutoProxyDisabled && s.UseSmartPacMode))
            {
                rep.PrimaryCauseId = "CAUSE_WINTUN_OR_WINHTTP";
                rep.Severity = DiagSeverity.Warn;
                rep.ConfidencePct = 88;
                if (s.OptTunMode && (string.Equals(s.GoTunStatus, "admin_required", StringComparison.OrdinalIgnoreCase) || !s.IsAdmin))
                {
                    rep.TitleRu = "Для драйвера TUN нужны права Администратора";
                    rep.ExplanationRu = "Без прав Администратора системный драйвер не запускается — можно перейти в безопасный режим через локальный шлюз или перезапуститься от Администратора.";
                    rep.CanAutoFix = true;
                    rep.FixActionId = "repair_all";
                    rep.FixButtonText = "Починить всё";
                    AddAdviceCapped(rep, DiagAdvicePlaybook.BuildAdminAdvice("запуск системного драйвера Wintun TUN требует прав Администратора."));
                }
                else
                {
                    rep.TitleRu = "В Windows отключена служба автонастройки прокси (WinHTTP)";
                    rep.ExplanationRu = "Из-за отключённой службы Smart PAC работает через запасной режим локального прокси.";
                    rep.CanAutoFix = true;
                    rep.FixActionId = "fix_winhttp_fallback";
                    rep.FixButtonText = "Починить всё";
                }
            }
            // Level 10: CAUSE_TSPU_OR_CARRIER (or Tunnel Stopped) (88%)
            else if (!s.TunnelRunning || !s.IsConnected ||
                     IsTspuDegradedClassification(s.DiagMatrixClassification) ||
                     s.Pwp5OldestUnackedMs > 12000L || s.Pwp5RxOooGapMs > 10000L ||
                     !s.AntiFreezeOk || channelsBroken || !s.UsingGoEngine && s.TunnelRunning)
            {
                rep.PrimaryCauseId = "CAUSE_TSPU_OR_CARRIER";
                rep.ConfidencePct = 88;
                if (!s.TunnelRunning || !s.IsConnected)
                {
                    rep.Severity = DiagSeverity.Warn;
                    rep.TitleRu = "Туннель сейчас выключен";
                    rep.ExplanationRu = "Запустите подключение, чтобы открыть доступ к AI-сервисам и зарубежным сайтам.";
                    rep.CanAutoFix = true;
                    rep.FixActionId = "repair_all";
                    rep.FixButtonText = "Запустить и починить";
                    SuppressCheck(rep, "channels", "туннель ещё не запущен");
                }
                else if (string.Equals(s.DiagMatrixClassification, "CF_ONLY_16KB", StringComparison.OrdinalIgnoreCase))
                {
                    rep.Severity = DiagSeverity.Error;
                    rep.TitleRu = "Провайдер ограничивает Cloudflare на 16 КБ";
                    rep.ExplanationRu = "Переключаем трафик на прямой/Phantom канал в обход ограничения провайдера.";
                    rep.CanAutoFix = true;
                    rep.FixActionId = "repair_all";
                    rep.FixButtonText = "Починить всё";
                }
                else if (string.Equals(s.DiagMatrixClassification, "FOREIGN_ASN_16KB", StringComparison.OrdinalIgnoreCase) ||
                         string.Equals(s.DiagMatrixClassification, "HYDRA_STALL", StringComparison.OrdinalIgnoreCase))
                {
                    rep.Severity = DiagSeverity.Error;
                    rep.TitleRu = "Провайдер замедляет или обрывает зарубежный канал";
                    rep.ExplanationRu = "Попробуем мгновенно разбудить канал и подобрать резервный узел без разрыва открытых AI-чатов.";
                    rep.CanAutoFix = true;
                    rep.FixActionId = "repair_all";
                    rep.FixButtonText = "Починить всё";
                }
                else if (string.Equals(s.DiagMatrixClassification, "SNI_ONLY_BLOCK", StringComparison.OrdinalIgnoreCase))
                {
                    rep.Severity = DiagSeverity.Error;
                    rep.TitleRu = "Провайдер фильтрует подключение по имени сайта";
                    rep.ExplanationRu = "Обновим профиль обхода маскировки и проверим доступ к AI-сервисам.";
                    rep.CanAutoFix = true;
                    rep.FixActionId = "repair_all";
                    rep.FixButtonText = "Починить всё";
                }
                else if (!s.UsingGoEngine)
                {
                    rep.Severity = DiagSeverity.Warn;
                    rep.TitleRu = "Работает запасной режим без основного Go-ядра";
                    rep.ExplanationRu = string.IsNullOrEmpty(s.GoEngineFallbackReason)
                        ? "Основной модуль uTLS не запустился — скорость и устойчивость к блокировкам снижены."
                        : s.GoEngineFallbackReason;
                    rep.CanAutoFix = true;
                    rep.FixActionId = "repair_all";
                    rep.FixButtonText = "Починить всё";
                }
                else
                {
                    rep.Severity = DiagSeverity.Error;
                    rep.TitleRu = "Нет ответа от зарубежных AI-серверов";
                    rep.ExplanationRu = "Попробуем разбудить канал или переключиться на резервный маршрут.";
                    rep.CanAutoFix = true;
                    rep.FixActionId = "repair_all";
                    rep.FixButtonText = "Починить всё";
                }
            }
            // Level 11: CAUSE_IDE_OR_MCP_BYPASS (93%) — or overload_503_429 special healthy case
            else if (overloadOnly)
            {
                rep.PrimaryCauseId = "CAUSE_HEALTHY";
                rep.Severity = DiagSeverity.Ok;
                rep.ConfidencePct = 100;
                rep.TitleRu = "Туннель исправен — серверы Google AI перегружены (503/429)";
                rep.ExplanationRu = "Ваш канал и PixelTunnel работают нормально. Серверы Google временно перегружены — просто повторите запрос через 10–15 секунд.";
                rep.CanAutoFix = false;
            }
            else if (s.ChannelsAllHealthy &&
                     (!s.AgEnvHealthy || s.StaleAgProcess || s.StaleLsProcess || s.LsNeedsPatch ||
                      s.McpServersNeedingHeal > 0 || s.McpStalePort || s.IdeLeakedSockets > 0 ||
                      (!string.IsNullOrEmpty(s.IdeLogSignal) && !string.Equals(s.IdeLogSignal, "overload_503_429", StringComparison.OrdinalIgnoreCase))))
            {
                rep.PrimaryCauseId = "CAUSE_IDE_OR_MCP_BYPASS";
                rep.Severity = DiagSeverity.Warn;
                rep.ConfidencePct = 93;

                bool onlyElectronRestartNeeded =
                    s.StaleAgProcess && s.AgEnvHealthy && !s.StaleLsProcess && !s.LsNeedsPatch &&
                    s.McpServersNeedingHeal == 0 && !s.McpStalePort;

                if (string.Equals(s.IdeLogSignal, "validation_required", StringComparison.OrdinalIgnoreCase))
                {
                    rep.TitleRu = "Google запросил подтверждение аккаунта в IDE";
                    rep.ExplanationRu = "В журнале Antigravity обнаружен запрос верификации аккаунта Google. Пройдите проверку на главном экране и повторите запрос.";
                    rep.CanAutoFix = false;
                    rep.FixActionId = "restart_ide";
                    rep.FixButtonText = "Перезапустить IDE";
                }
                else if (string.Equals(s.IdeLogSignal, "auth_401", StringComparison.OrdinalIgnoreCase))
                {
                    rep.TitleRu = "Сессия аккаунта Google в редакторе устарела";
                    rep.ExplanationRu = "Туннель работает исправно, но в Antigravity нужно перезайти в аккаунт или перезапустить редактор.";
                    rep.CanAutoFix = false;
                    rep.FixActionId = "restart_ide";
                    rep.FixButtonText = "Перезапустить IDE";
                }
                else if (onlyElectronRestartNeeded)
                {
                    rep.TitleRu = "Туннель работает, но AI-редактору нужен перезапуск";
                    rep.ExplanationRu = "Antigravity был открыт до запуска туннеля и всё ещё подключается к сети напрямую в обход шлюза.";
                    rep.CanAutoFix = false;
                    rep.FixActionId = "restart_ide";
                    rep.FixButtonText = "Перезапустить IDE";
                }
                else
                {
                    rep.TitleRu = "Туннель работает, но нужно обновить настройки IDE и MCP";
                    rep.ExplanationRu = "Настройки Antigravity или серверов MCP не указывают на активный локальный шлюз.";
                    rep.CanAutoFix = true;
                    rep.FixActionId = "repair_all";
                    rep.FixButtonText = "Починить всё";
                }
            }
            // Level 12: CAUSE_HEALTHY (100%)
            else
            {
                rep.PrimaryCauseId = "CAUSE_HEALTHY";
                rep.Severity = DiagSeverity.Ok;
                rep.ConfidencePct = 100;
                rep.TitleRu = "Всё работает исправно";
                rep.ExplanationRu = "Доступ к AI и зарубежным сайтам идёт через туннель, российские сайты — напрямую.";
                rep.CanAutoFix = false;
            }

            // Secondary independent causes & advice cards (strictly capped: max 2 secondary, max 2 advice cards)
            AppendSecondaryAndAdvice(rep, s);
            return rep;
        }

        private static bool IsTspuDegradedClassification(string cls)
        {
            if (string.IsNullOrEmpty(cls)) return false;
            return string.Equals(cls, "CF_ONLY_16KB", StringComparison.OrdinalIgnoreCase) ||
                   string.Equals(cls, "SNI_ONLY_BLOCK", StringComparison.OrdinalIgnoreCase) ||
                   string.Equals(cls, "FOREIGN_ASN_16KB", StringComparison.OrdinalIgnoreCase) ||
                   string.Equals(cls, "HYDRA_STALL", StringComparison.OrdinalIgnoreCase);
        }

        private static void SuppressCheck(DiagRootCauseReport rep, string checkId, string reasonRu)
        {
            rep.SuppressedCheckIds.Add(checkId);
            if (!rep.SuppressedReasons.ContainsKey(checkId))
            {
                rep.SuppressedReasons[checkId] = reasonRu;
            }
        }

        private static void AddAdviceCapped(DiagRootCauseReport rep, DiagAdviceCard card)
        {
            if (card == null || rep.AdviceCards.Count >= 2) return;
            for (int i = 0; i < rep.AdviceCards.Count; i++)
            {
                if (string.Equals(rep.AdviceCards[i].AdviceId, card.AdviceId, StringComparison.Ordinal))
                    return;
            }
            rep.AdviceCards.Add(card);
        }

        private static void AddSecondaryCapped(DiagRootCauseReport rep, string causeId, DiagSeverity sev, string titleRu, string actionId, string actionTextRu)
        {
            if (rep.SecondaryCauses.Count >= 2 || string.Equals(rep.PrimaryCauseId, causeId, StringComparison.Ordinal))
                return;
            for (int i = 0; i < rep.SecondaryCauses.Count; i++)
            {
                if (string.Equals(rep.SecondaryCauses[i].CauseId, causeId, StringComparison.Ordinal))
                    return;
            }
            rep.SecondaryCauses.Add(new DiagSecondaryCause
            {
                CauseId = causeId,
                Severity = sev,
                TitleRu = titleRu,
                ActionId = actionId ?? "",
                ActionTextRu = actionTextRu ?? ""
            });
        }

        private static void AppendSecondaryAndAdvice(DiagRootCauseReport rep, DiagSignalSnapshot s)
        {
            if (s.PoisonedHostsCount > 0 && !string.Equals(rep.PrimaryCauseId, "CAUSE_HOSTS_OR_DNS_HIJACK", StringComparison.Ordinal))
            {
                AddSecondaryCapped(rep, "CAUSE_HOSTS_OR_DNS_HIJACK", DiagSeverity.Error,
                    "В файле hosts найдены старые перехваты адресов",
                    s.IsAdmin ? "fix_hosts" : "elevate_admin",
                    s.IsAdmin ? "Очистить hosts" : "Запустить от Администратора");
                if (!s.IsAdmin)
                {
                    AddAdviceCapped(rep, DiagAdvicePlaybook.BuildAdminAdvice("для очистки файла hosts нужны права Администратора."));
                }
            }

            if (!string.IsNullOrEmpty(s.ForeignDefaultTun) && !string.Equals(rep.PrimaryCauseId, "CAUSE_FOREIGN_VPN_TUN", StringComparison.Ordinal))
            {
                AddSecondaryCapped(rep, "CAUSE_FOREIGN_VPN_TUN", DiagSeverity.Warn,
                    "Активен другой VPN (" + s.ForeignDefaultTun + ")",
                    s.OptTunMode ? "fix_tun_safe_mode" : "",
                    s.OptTunMode ? "Безопасный режим" : "");
                AddAdviceCapped(rep, DiagAdvicePlaybook.BuildForeignVpnAdvice(s.ForeignDefaultTun, s.OptTunMode));
            }

            if (s.StaleAgProcess && !rep.SuppressedCheckIds.Contains("ide_check") &&
                !string.Equals(rep.PrimaryCauseId, "CAUSE_IDE_OR_MCP_BYPASS", StringComparison.Ordinal) &&
                s.TunnelRunning && s.IsConnected)
            {
                AddSecondaryCapped(rep, "CAUSE_IDE_RESTART", DiagSeverity.Warn,
                    "Antigravity IDE запущен до туннеля",
                    "restart_ide",
                    "Перезапустить IDE");
            }

            if (s.NodeNeedsUpgrade)
            {
                AddSecondaryCapped(rep, "CAUSE_NODE_UPGRADE", DiagSeverity.Info,
                    "Устаревшая версия Node.js для MCP",
                    "", "");
                AddAdviceCapped(rep, DiagAdvicePlaybook.BuildNodeUpgradeAdvice(s.NodeVersion));
            }
        }

        public static string TranslateXRayClassificationRu(string classification)
        {
            string cls = (classification ?? "").Trim().ToUpperInvariant();
            if (cls == "HEALTHY") return "Сеть чиста";
            if (cls == "CF_ONLY_16KB") return "Блокировка Cloudflare 16 КБ";
            if (cls == "FOREIGN_ASN_16KB") return "Ограничение 16 КБ на канале";
            if (cls == "SNI_ONLY_BLOCK") return "Блокировка по имени сайта";
            if (cls == "HYDRA_STALL") return "Обрыв резервного канала";
            return "Нет данных";
        }
    }

    public static class DiagSiteTestParser
    {
        public static DiagSiteTestResult ParseDiagSiteTestJson(string rawJson)
        {
            var res = new DiagSiteTestResult();
            if (string.IsNullOrEmpty(rawJson)) return res;
            var obj = DiagJson.Deserialize(rawJson) as Dictionary<string, object>;
            if (obj == null) return res;

            res.Ok = DiagJson.GetBool(obj, "ok", false);
            res.Domain = DiagJson.GetStr(obj, "domain") ?? "";
            res.FinalHost = DiagJson.GetStr(obj, "final_host") ?? "";
            res.PacRoute = DiagJson.GetStr(obj, "pac_route") ?? "";
            res.PacRule = DiagJson.GetStr(obj, "pac_rule") ?? "";
            res.PacRole = DiagJson.GetStr(obj, "pac_role") ?? "";
            res.TunActive = DiagJson.GetBool(obj, "tun_active", false);
            res.DohOk = DiagJson.GetBool(obj, "doh_ok", false);
            res.DohIps = DiagJson.GetStrList(obj, "doh_ips");
            res.DirectOk = DiagJson.GetBool(obj, "direct_ok", false);
            res.DirectStatus = DiagJson.GetInt(obj, "direct_status", 0);
            res.DirectMs = DiagJson.GetLong(obj, "direct_ms", 0L);
            res.DirectErr = DiagJson.GetStr(obj, "direct_err") ?? "";
            res.ProxyOk = DiagJson.GetBool(obj, "proxy_ok", false);
            res.ProxyStatus = DiagJson.GetInt(obj, "proxy_status", 0);
            res.ProxyMs = DiagJson.GetLong(obj, "proxy_ms", 0L);
            res.ProxyErr = DiagJson.GetStr(obj, "proxy_err") ?? "";
            res.TunnelOk = DiagJson.GetBool(obj, "tunnel_ok", false);
            res.TunnelStatus = DiagJson.GetInt(obj, "tunnel_status", 0);
            res.TunnelMs = DiagJson.GetLong(obj, "tunnel_ms", 0L);
            res.TunnelErr = DiagJson.GetStr(obj, "tunnel_err") ?? "";
            res.Deps = DiagJson.GetStrList(obj, "deps");
            res.VerdictCode = (DiagJson.GetStr(obj, "verdict_code") ?? "").Trim().ToUpperInvariant();
            res.VerdictRu = DiagJson.GetStr(obj, "verdict_ru") ?? "";
            res.CanAddToTunnel = DiagJson.GetBool(obj, "can_add_to_tunnel", false);
            return res;
        }

        public static DiagXrayFastResult ParseXrayFastJson(string rawJson)
        {
            var res = new DiagXrayFastResult();
            if (string.IsNullOrEmpty(rawJson)) return res;
            var obj = DiagJson.Deserialize(rawJson) as Dictionary<string, object>;
            if (obj == null) return res;

            res.Available = obj.ContainsKey("cards");
            res.Ok = DiagJson.GetBool(obj, "ok", false);
            res.Overall = DiagJson.GetStr(obj, "overall") ?? "";
            res.DurationMs = DiagJson.GetLong(obj, "duration_ms", 0L);

            var tunDict = DiagJson.GetDict(obj, "tun_status");
            if (tunDict != null)
            {
                res.TunEnabled = DiagJson.GetBool(tunDict, "enabled", false);
                res.TunActive = DiagJson.GetBool(tunDict, "active", false);
                res.TunStatus = DiagJson.GetStr(tunDict, "status") ?? "";
                res.TunLastError = DiagJson.GetStr(tunDict, "last_error") ?? "";
            }

            var cards = DiagJson.GetList(obj, "cards");
            if (cards != null)
            {
                for (int i = 0; i < cards.Count; i++)
                {
                    var card = cards[i] as Dictionary<string, object>;
                    if (card == null) continue;
                    string id = (DiagJson.GetStr(card, "id") ?? "").Trim().ToLowerInvariant();
                    string status = (DiagJson.GetStr(card, "status") ?? "").Trim().ToLowerInvariant();
                    string summary = DiagJson.GetStr(card, "summary") ?? "";
                    var metrics = DiagJson.GetDict(card, "metrics");

                    if (id == "isp_hosts")
                    {
                        res.IspSummary = summary;
                        if (metrics != null)
                        {
                            res.HostsBlocked = DiagJson.GetBool(metrics, "hosts_blocked", false);
                            res.HostsEntries = DiagJson.GetStrList(metrics, "hosts_entries");
                            res.DohOk = DiagJson.GetBool(metrics, "doh_ok", true);
                            res.DnsSinkhole = DiagJson.GetBool(metrics, "dns_sinkhole", false);
                            res.DohUpstream = DiagJson.GetStr(metrics, "doh_upstream") ?? "";
                            res.ResolvedIp = DiagJson.GetStr(metrics, "resolved_ip") ?? "";
                        }
                    }
                    else if (id == "utls_mitm")
                    {
                        res.UtlsSummary = summary;
                        if (metrics != null)
                        {
                            res.UtlsMitmDetected = DiagJson.GetBool(metrics, "mitm_detected", status == "warn");
                            res.UtlsMitmIssuer = DiagJson.GetStr(metrics, "issuer") ?? "";
                            res.SpkiPinOk = DiagJson.GetBool(metrics, "spki_pin_ok", true);
                        }
                    }
                    else if (id == "ide_sockets")
                    {
                        res.IdeSocketsSummary = summary;
                        if (metrics != null)
                        {
                            res.LeakedSocketsCount = DiagJson.GetInt(metrics, "leaked_sockets", 0);
                            res.AntigravityLsFound = DiagJson.GetInt(metrics, "antigravity_ls_found", 0);
                            res.AntigravityLsVerified = DiagJson.GetInt(metrics, "antigravity_ls_verified", 0);
                            res.AntigravityLsUnpatched = DiagJson.GetInt(metrics, "antigravity_ls_unpatched", 0);
                        }
                    }
                    else if (id == "ai_pulse")
                    {
                        res.AiPulseSummary = summary;
                    }
                }
            }
            return res;
        }

        public static DiagMcpInspectResult ParseMcpInspectJson(string rawJson)
        {
            var res = new DiagMcpInspectResult();
            if (string.IsNullOrEmpty(rawJson)) return res;
            var obj = DiagJson.Deserialize(rawJson) as Dictionary<string, object>;
            if (obj == null) return res;

            res.Available = true;
            res.Ok = DiagJson.GetBool(obj, "ok", false);
            res.ConfigsScanned = DiagJson.GetInt(obj, "configs_scanned", 0);
            res.ServersNeedingHeal = DiagJson.GetInt(obj, "servers_needing_heal", 0);
            res.Paths = DiagJson.GetStrList(obj, "paths");
            res.NodeVersion = DiagJson.GetStr(obj, "node_version") ?? "";
            res.NodeSupportsEnvProxy = DiagJson.GetBool(obj, "node_supports_env_proxy", true);
            res.NodeNeedsUpgrade = DiagJson.GetBool(obj, "node_needs_upgrade", false);
            res.NodeWarning = DiagJson.GetStr(obj, "node_warning") ?? "";

            object staleRaw;
            if (obj.TryGetValue("stale_port_configs", out staleRaw) && staleRaw != null)
            {
                var staleList = staleRaw as List<object>;
                if (staleList != null)
                {
                    for (int i = 0; i < staleList.Count; i++)
                    {
                        if (staleList[i] != null) res.StalePortConfigs.Add(staleList[i].ToString());
                    }
                }
                else
                {
                    int staleCount;
                    if (int.TryParse(staleRaw.ToString(), NumberStyles.Any, CultureInfo.InvariantCulture, out staleCount))
                    {
                        for (int i = 0; i < staleCount; i++)
                        {
                            res.StalePortConfigs.Add("config#" + (i + 1).ToString(CultureInfo.InvariantCulture));
                        }
                    }
                }
            }
            return res;
        }

        public static DiagTiersInspectResult ParseTiersInspectJson(string rawJson)
        {
            var res = new DiagTiersInspectResult();
            if (string.IsNullOrEmpty(rawJson)) return res;
            var obj = DiagJson.Deserialize(rawJson) as Dictionary<string, object>;
            if (obj == null) return res;

            res.Available = true;
            res.Ok = DiagJson.GetBool(obj, "ok", false);
            var scan = DiagJson.GetDict(obj, "scan");
            if (scan != null)
            {
                res.ScanDetected = DiagJson.GetBool(scan, "detected", false);
                res.ScanLogFile = DiagJson.GetStr(scan, "log_file") ?? "";
                res.ScanMatchToken = DiagJson.GetStr(scan, "match_token") ?? "";
            }
            return res;
        }
    }

    internal static class DiagJson
    {
        public static object Deserialize(string json)
        {
            if (string.IsNullOrEmpty(json)) return null;
            int idx = 0;
            try { return ParseValue(json, ref idx); }
            catch { return null; }
        }

        public static Dictionary<string, object> GetDict(Dictionary<string, object> d, string key)
        {
            object v;
            if (d != null && d.TryGetValue(key, out v)) return v as Dictionary<string, object>;
            return null;
        }

        public static List<object> GetList(Dictionary<string, object> d, string key)
        {
            object v;
            if (d != null && d.TryGetValue(key, out v)) return v as List<object>;
            return null;
        }

        public static List<string> GetStrList(Dictionary<string, object> d, string key)
        {
            var res = new List<string>();
            var lst = GetList(d, key);
            if (lst != null)
            {
                for (int i = 0; i < lst.Count; i++)
                {
                    if (lst[i] != null) res.Add(lst[i].ToString());
                }
            }
            return res;
        }

        public static string GetStr(Dictionary<string, object> d, string key)
        {
            object v;
            if (d != null && d.TryGetValue(key, out v) && v != null) return v.ToString();
            return null;
        }

        public static bool GetBool(Dictionary<string, object> d, string key, bool def)
        {
            object v;
            if (d != null && d.TryGetValue(key, out v) && v != null)
            {
                if (v is bool) return (bool)v;
                bool b;
                if (bool.TryParse(v.ToString(), out b)) return b;
            }
            return def;
        }

        public static int GetInt(Dictionary<string, object> d, string key, int def)
        {
            object v;
            if (d != null && d.TryGetValue(key, out v) && v != null)
            {
                if (v is long) return (int)(long)v;
                if (v is double) return (int)(double)v;
                int i;
                if (int.TryParse(v.ToString(), NumberStyles.Any, CultureInfo.InvariantCulture, out i)) return i;
            }
            return def;
        }

        public static long GetLong(Dictionary<string, object> d, string key, long def)
        {
            object v;
            if (d != null && d.TryGetValue(key, out v) && v != null)
            {
                if (v is long) return (long)v;
                if (v is double) return (long)(double)v;
                long l;
                if (long.TryParse(v.ToString(), NumberStyles.Any, CultureInfo.InvariantCulture, out l)) return l;
            }
            return def;
        }

        private static void SkipWs(string s, ref int i)
        {
            while (i < s.Length && char.IsWhiteSpace(s[i])) i++;
        }

        private static object ParseValue(string s, ref int i)
        {
            SkipWs(s, ref i);
            if (i >= s.Length) return null;
            char c = s[i];
            if (c == '{') return ParseObject(s, ref i);
            if (c == '[') return ParseArray(s, ref i);
            if (c == '"') return ParseString(s, ref i);
            if (c == 't' && i + 4 <= s.Length && s.Substring(i, 4) == "true") { i += 4; return true; }
            if (c == 'f' && i + 5 <= s.Length && s.Substring(i, 5) == "false") { i += 5; return false; }
            if (c == 'n' && i + 4 <= s.Length && s.Substring(i, 4) == "null") { i += 4; return null; }
            return ParseNumber(s, ref i);
        }

        private static Dictionary<string, object> ParseObject(string s, ref int i)
        {
            var dict = new Dictionary<string, object>(StringComparer.OrdinalIgnoreCase);
            i++;
            while (i < s.Length)
            {
                SkipWs(s, ref i);
                if (i >= s.Length) break;
                if (s[i] == '}') { i++; return dict; }
                string key = ParseString(s, ref i);
                SkipWs(s, ref i);
                if (i < s.Length && s[i] == ':') i++;
                dict[key ?? ""] = ParseValue(s, ref i);
                SkipWs(s, ref i);
                if (i < s.Length && s[i] == ',') i++;
            }
            return dict;
        }

        private static List<object> ParseArray(string s, ref int i)
        {
            var list = new List<object>();
            i++;
            while (i < s.Length)
            {
                SkipWs(s, ref i);
                if (i >= s.Length) break;
                if (s[i] == ']') { i++; return list; }
                list.Add(ParseValue(s, ref i));
                SkipWs(s, ref i);
                if (i < s.Length && s[i] == ',') i++;
            }
            return list;
        }

        private static string ParseString(string s, ref int i)
        {
            if (i >= s.Length || s[i] != '"') return null;
            i++;
            var sb = new StringBuilder();
            while (i < s.Length)
            {
                char c = s[i++];
                if (c == '"') return sb.ToString();
                if (c == '\\' && i < s.Length)
                {
                    char e = s[i++];
                    if (e == 'n') sb.Append('\n');
                    else if (e == 'r') sb.Append('\r');
                    else if (e == 't') sb.Append('\t');
                    else if (e == 'b') sb.Append('\b');
                    else if (e == 'f') sb.Append('\f');
                    else if (e == 'u' && i + 4 <= s.Length)
                    {
                        ushort u;
                        if (ushort.TryParse(s.Substring(i, 4), NumberStyles.HexNumber, CultureInfo.InvariantCulture, out u))
                            sb.Append((char)u);
                        i += 4;
                    }
                    else sb.Append(e);
                }
                else sb.Append(c);
            }
            return sb.ToString();
        }

        private static object ParseNumber(string s, ref int i)
        {
            int start = i;
            bool isFloat = false;
            if (i < s.Length && s[i] == '-') i++;
            while (i < s.Length)
            {
                char c = s[i];
                if (char.IsDigit(c)) { i++; }
                else if (c == '.' || c == 'e' || c == 'E' || c == '+' || c == '-')
                {
                    isFloat = true;
                    i++;
                }
                else break;
            }
            string num = s.Substring(start, i - start);
            if (!isFloat)
            {
                long l;
                if (long.TryParse(num, NumberStyles.Integer, CultureInfo.InvariantCulture, out l)) return l;
            }
            double d;
            if (double.TryParse(num, NumberStyles.Float, CultureInfo.InvariantCulture, out d)) return d;
            return 0L;
        }
    }
}
