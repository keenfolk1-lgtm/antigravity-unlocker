using System;
using System.Collections.Generic;
using System.Globalization;
using System.Text;

namespace PixelTunnel
{
    public sealed class PixelRulePack
    {
        public string Id;
        public string TitleRu;
        public string SubtitleRu;
        public string[] Domains;

        public PixelRulePack(string id, string titleRu, string subtitleRu, string[] domains)
        {
            Id = id ?? "";
            TitleRu = titleRu ?? "";
            SubtitleRu = subtitleRu ?? "";
            Domains = domains ?? new string[0];
        }
    }

    public static class PixelRulePresets
    {
        public static readonly PixelRulePack[] All = new PixelRulePack[]
        {
            new PixelRulePack(
                "ai_dev",
                "AI и разработка",
                "Claude, OpenAI, Copilot, GitHub, HF",
                new string[]
                {
                    "claude.ai", "anthropic.com", "chatgpt.com", "openai.com",
                    "oaistatic.com", "oaiusercontent.com", "github.com",
                    "githubusercontent.com", "copilot.github.com", "huggingface.co"
                }
            ),
            new PixelRulePack(
                "gaming",
                "Игры и магазины",
                "Steam, Epic Games, Riot, Twitch, Nexus",
                new string[]
                {
                    "steampowered.com", "steamcommunity.com", "steamstatic.com",
                    "epicgames.com", "riotgames.com", "twitch.tv",
                    "ttvnw.net", "nexusmods.com", "curseforge.com"
                }
            ),
            new PixelRulePack(
                "design_work",
                "Дизайн и работа",
                "Figma, Notion, Canva, Miro, Behance",
                new string[]
                {
                    "figma.com", "notion.so", "canva.com", "miro.com",
                    "behance.net", "dribbble.com", "linear.app", "vercel.com"
                }
            ),
            new PixelRulePack(
                "media_music",
                "Музыка и кино",
                "Spotify, SoundCloud, Netflix, Vimeo",
                new string[]
                {
                    "spotify.com", "scdn.co", "soundcloud.com", "sndcdn.com",
                    "netflix.com", "nflxvideo.net", "vimeo.com", "vimeocdn.com"
                }
            )
        };

        public static bool IsPackActive(List<string> proxyDomains, PixelRulePack pack)
        {
            if (proxyDomains == null || pack == null || pack.Domains == null || pack.Domains.Length == 0)
                return false;
            var existing = new HashSet<string>(proxyDomains, StringComparer.OrdinalIgnoreCase);
            for (int i = 0; i < pack.Domains.Length; i++)
            {
                if (!existing.Contains(pack.Domains[i]))
                    return false;
            }
            return true;
        }

        public static string NormalizeStrictDomain(string raw)
        {
            if (string.IsNullOrWhiteSpace(raw)) return "";
            string s = raw.Trim().ToLowerInvariant();
            for (int i = 0; i < s.Length; i++)
            {
                char ch = s[i];
                if (ch < 0x20 || ch == 0x7f || char.IsWhiteSpace(ch) ||
                    ch == '\'' || ch == '"' || ch == ';' || ch == '(' || ch == ')' ||
                    ch == '\\' || ch == '<' || ch == '>' || ch == '{' || ch == '}' || ch == '`')
                {
                    return "";
                }
            }
            int schemeIdx = s.IndexOf("://", StringComparison.Ordinal);
            if (schemeIdx >= 0) s = s.Substring(schemeIdx + 3);
            int delim = s.IndexOfAny(new char[] { '/', '?', '#' });
            string auth = delim >= 0 ? s.Substring(0, delim) : s;
            int atIdx = auth.LastIndexOf('@');
            if (atIdx >= 0) auth = auth.Substring(atIdx + 1);
            s = auth;
            if (string.IsNullOrEmpty(s) || s.IndexOf('[') >= 0 || s.IndexOf(']') >= 0) return "";

            int colonIdx = s.LastIndexOf(':');
            if (colonIdx >= 0)
            {
                string portPart = s.Substring(colonIdx + 1);
                int portNum;
                if (portPart.Length == 0 || !int.TryParse(portPart, out portNum) || portNum < 1 || portNum > 65535)
                    return "";
                s = s.Substring(0, colonIdx);
            }

            if (s.StartsWith("*.")) s = s.Substring(2);
            if (s.StartsWith("www.")) s = s.Substring(4);
            s = s.Trim('.');
            if (s.Length < 4 || s.Length > 253 || s.IndexOf('.') < 1 || s.IndexOf("..", StringComparison.Ordinal) >= 0)
                return "";

            string[] labels = s.Split('.');
            bool allNumeric = true;
            for (int i = 0; i < labels.Length; i++)
            {
                string lbl = labels[i];
                if (lbl.Length < 1 || lbl.Length > 63 || lbl[0] == '-' || lbl[lbl.Length - 1] == '-')
                    return "";
                for (int j = 0; j < lbl.Length; j++)
                {
                    char c = lbl[j];
                    bool ok = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-';
                    if (!ok) return "";
                    if (c < '0' || c > '9') allNumeric = false;
                }
            }
            if (allNumeric) return "";
            if (Uri.CheckHostName(s) != UriHostNameType.Dns) return "";
            return s;
        }

        public static string EncodePxPack(List<string> proxyDomains, List<string> directDomains)
        {
            var pClean = DeduplicateNormalized(proxyDomains);
            var dClean = DeduplicateNormalized(directDomains);
            string payload = "P:" + string.Join(",", pClean.ToArray()) + "|D:" + string.Join(",", dClean.ToArray());
            string b64 = Convert.ToBase64String(Encoding.UTF8.GetBytes(payload))
                .TrimEnd('=')
                .Replace('+', '-')
                .Replace('/', '_');
            return "pxpack://v1/" + b64;
        }

        public static bool TryDecodePxPack(string input, out List<string> proxyDomains, out List<string> directDomains, out string errorRu)
        {
            proxyDomains = new List<string>();
            directDomains = new List<string>();
            errorRu = "";

            if (string.IsNullOrWhiteSpace(input))
            {
                errorRu = "Буфер обмена пуст — сначала скопируйте строку вида pxpack://v1/...";
                return false;
            }
            string trimmed = input.Trim();
            if (trimmed.Length > 16384)
            {
                errorRu = "Строка правил слишком длинная (превышен лимит 16 КБ).";
                return false;
            }
            const string prefix = "pxpack://v1/";
            if (!trimmed.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
            {
                errorRu = "Неверный формат — ожидается строка, начинающаяся с pxpack://v1/";
                return false;
            }
            string b64Url = trimmed.Substring(prefix.Length).Trim();
            if (string.IsNullOrEmpty(b64Url))
            {
                errorRu = "Пустой пакет правил после pxpack://v1/.";
                return false;
            }

            string b64 = b64Url.Replace('-', '+').Replace('_', '/');
            int mod = b64.Length % 4;
            if (mod == 2) b64 += "==";
            else if (mod == 3) b64 += "=";
            else if (mod == 1)
            {
                errorRu = "Повреждённая строка pxpack:// (неверная длина Base64).";
                return false;
            }

            string decoded;
            try
            {
                byte[] bytes = Convert.FromBase64String(b64);
                decoded = Encoding.UTF8.GetString(bytes);
            }
            catch
            {
                errorRu = "Не удалось расшифровать строку pxpack:// (ошибка Base64).";
                return false;
            }

            if (string.IsNullOrWhiteSpace(decoded) || decoded.IndexOf("P:", StringComparison.Ordinal) < 0)
            {
                errorRu = "Неизвестная структура пакета правил pxpack://.";
                return false;
            }

            var pSeen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var dSeen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            string[] sections = decoded.Split('|');
            for (int si = 0; si < sections.Length; si++)
            {
                string sec = sections[si];
                bool isProxy = sec.StartsWith("P:", StringComparison.Ordinal);
                bool isDirect = sec.StartsWith("D:", StringComparison.Ordinal);
                if (!isProxy && !isDirect) continue;

                string body = sec.Substring(2);
                if (string.IsNullOrWhiteSpace(body)) continue;
                string[] items = body.Split(new char[] { ',' }, StringSplitOptions.RemoveEmptyEntries);
                for (int di = 0; di < items.Length; di++)
                {
                    if (proxyDomains.Count + directDomains.Count >= 256)
                    {
                        errorRu = "Превышен лимит в 256 доменов в одном пакете pxpack://.";
                        return false;
                    }
                    string norm = NormalizeStrictDomain(items[di]);
                    if (string.IsNullOrEmpty(norm))
                    {
                        errorRu = "Пакет содержит некорректный домен и отклонён из соображений безопасности.";
                        return false;
                    }
                    if (isProxy)
                    {
                        if (pSeen.Add(norm)) proxyDomains.Add(norm);
                    }
                    else
                    {
                        if (dSeen.Add(norm)) directDomains.Add(norm);
                    }
                }
            }

            if (proxyDomains.Count == 0 && directDomains.Count == 0)
            {
                errorRu = "В импортируемом пакете не найдено ни одного домена.";
                return false;
            }
            return true;
        }

        private static List<string> DeduplicateNormalized(List<string> rawList)
        {
            var outList = new List<string>();
            if (rawList == null) return outList;
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            for (int i = 0; i < rawList.Count; i++)
            {
                string norm = NormalizeStrictDomain(rawList[i]);
                if (!string.IsNullOrEmpty(norm) && seen.Add(norm))
                    outList.Add(norm);
            }
            return outList;
        }
    }

    public sealed class AntiSabotageWatchdogState
    {
        public const double DefaultToastCooldownMinutes = 30.0;
        public const double DisconnectGraceSeconds = 15.0;

        private readonly Dictionary<string, DateTime> _lastToastUtcByKey = new Dictionary<string, DateTime>(StringComparer.OrdinalIgnoreCase);
        private DateTime _disconnectedSinceUtc = DateTime.MinValue;

        public bool HasActiveConflict;
        public string ActiveConflictKey = "";
        public string ActiveConflictTitleRu = "";
        public string ActiveConflictBodyRu = "";

        public void EvaluateTick(
            DateTime nowUtc,
            bool tunnelRunning,
            bool isConnected,
            string foreignVpnAdapter,
            string externalDesyncTool,
            bool wasManualStop,
            out bool shouldToast,
            out string toastTitle,
            out string toastBody)
        {
            shouldToast = false;
            toastTitle = "";
            toastBody = "";

            string nextKey = "";
            string nextTitle = "";
            string nextBody = "";

            string cleanForeign = (foreignVpnAdapter ?? "").Trim();
            string cleanDesync = (externalDesyncTool ?? "").Trim();

            if (!string.IsNullOrEmpty(cleanForeign))
            {
                _disconnectedSinceUtc = DateTime.MinValue;
                nextKey = "vpn:" + cleanForeign.ToLowerInvariant();
                nextTitle = "Обнаружен конфликт с другим VPN";
                nextBody = string.Format("Адаптер «{0}» может перехватывать трафик и мешать PixelTunnel. Нажмите для диагностики.", cleanForeign);
            }
            else if (!string.IsNullOrEmpty(cleanDesync))
            {
                _disconnectedSinceUtc = DateTime.MinValue;
                nextKey = "desync:" + cleanDesync.ToLowerInvariant();
                nextTitle = "Сторонний обход DPI: " + cleanDesync;
                nextBody = "Активный перехват пакетов может вызывать обрывы. Нажмите, чтобы открыть диагностику.";
            }
            else if (tunnelRunning && !wasManualStop && !isConnected)
            {
                if (_disconnectedSinceUtc == DateTime.MinValue)
                    _disconnectedSinceUtc = nowUtc;
                if ((nowUtc - _disconnectedSinceUtc).TotalSeconds >= DisconnectGraceSeconds)
                {
                    nextKey = "tunnel_down";
                    nextTitle = "PixelTunnel потерял связь с узлом";
                    nextBody = "Туннель переподключается дольше обычного. Нажмите для быстрой диагностики.";
                }
            }
            else
            {
                _disconnectedSinceUtc = DateTime.MinValue;
            }

            if (string.IsNullOrEmpty(nextKey))
            {
                HasActiveConflict = false;
                ActiveConflictKey = "";
                ActiveConflictTitleRu = "";
                ActiveConflictBodyRu = "";
                return;
            }

            HasActiveConflict = true;
            ActiveConflictKey = nextKey;
            ActiveConflictTitleRu = nextTitle;
            ActiveConflictBodyRu = nextBody;

            DateTime prevToast;
            if (!_lastToastUtcByKey.TryGetValue(nextKey, out prevToast) ||
                (nowUtc - prevToast).TotalMinutes >= DefaultToastCooldownMinutes)
            {
                _lastToastUtcByKey[nextKey] = nowUtc;
                shouldToast = true;
                toastTitle = nextTitle;
                toastBody = nextBody;
            }
        }
    }

    public sealed class LiveSpeedHistory
    {
        public const int MaxSamples = 36;
        public const double MinScaleKbps = 1000.0;

        private readonly List<double> _downKbps = new List<double>();
        private readonly List<double> _upKbps = new List<double>();
        private bool _hasAnchor;
        private long _prevBytesDown;
        private long _prevBytesUp;
        private DateTime _prevUtc;

        public double LastDownKbps { get; private set; }
        public double LastUpKbps { get; private set; }
        public double PeakKbps { get; private set; }

        public LiveSpeedHistory()
        {
            for (int i = 0; i < MaxSamples; i++)
            {
                _downKbps.Add(0.0);
                _upKbps.Add(0.0);
            }
        }

        public void Reset()
        {
            _hasAnchor = false;
            _prevBytesDown = 0;
            _prevBytesUp = 0;
            _prevUtc = DateTime.MinValue;
            LastDownKbps = 0.0;
            LastUpKbps = 0.0;
            PeakKbps = 0.0;
            for (int i = 0; i < _downKbps.Count; i++)
            {
                _downKbps[i] = 0.0;
                _upKbps[i] = 0.0;
            }
        }

        public void PushCounters(long totalBytesDown, long totalBytesUp, DateTime nowUtc)
        {
            if (totalBytesDown < 0) totalBytesDown = 0;
            if (totalBytesUp < 0) totalBytesUp = 0;

            if (!_hasAnchor)
            {
                _hasAnchor = true;
                _prevBytesDown = totalBytesDown;
                _prevBytesUp = totalBytesUp;
                _prevUtc = nowUtc;
                return;
            }

            if (totalBytesDown < _prevBytesDown || totalBytesUp < _prevBytesUp)
            {
                _prevBytesDown = totalBytesDown;
                _prevBytesUp = totalBytesUp;
                _prevUtc = nowUtc;
                AppendSample(0.0, 0.0);
                return;
            }

            double dt = (nowUtc - _prevUtc).TotalSeconds;
            if (dt < 0.25) return;
            if (dt > 30.0) dt = 30.0;

            long dDown = totalBytesDown - _prevBytesDown;
            long dUp = totalBytesUp - _prevBytesUp;
            _prevBytesDown = totalBytesDown;
            _prevBytesUp = totalBytesUp;
            _prevUtc = nowUtc;

            double downKbps = (dDown * 8.0) / (dt * 1000.0);
            double upKbps = (dUp * 8.0) / (dt * 1000.0);
            AppendSample(downKbps, upKbps);
        }

        public void AppendSample(double downKbps, double upKbps)
        {
            if (downKbps < 0.0 || double.IsNaN(downKbps) || double.IsInfinity(downKbps)) downKbps = 0.0;
            if (upKbps < 0.0 || double.IsNaN(upKbps) || double.IsInfinity(upKbps)) upKbps = 0.0;
            LastDownKbps = downKbps;
            LastUpKbps = upKbps;

            _downKbps.Add(downKbps);
            _upKbps.Add(upKbps);
            while (_downKbps.Count > MaxSamples) _downKbps.RemoveAt(0);
            while (_upKbps.Count > MaxSamples) _upKbps.RemoveAt(0);

            double maxVal = 0.0;
            for (int i = 0; i < _downKbps.Count; i++)
            {
                if (_downKbps[i] > maxVal) maxVal = _downKbps[i];
            }
            PeakKbps = maxVal;
        }

        public double ScaleMaxKbps()
        {
            return Math.Max(MinScaleKbps, PeakKbps * 1.15);
        }

        public double[] SnapshotDownKbps()
        {
            return _downKbps.ToArray();
        }

        public static string FormatSpeedRu(double kbps)
        {
            if (kbps < 1.0 || double.IsNaN(kbps) || double.IsInfinity(kbps))
                return "0 \u041a\u0431\u0438\u0442/\u0441";
            if (kbps < 1000.0)
                return string.Format(CultureInfo.InvariantCulture, "{0:0} \u041a\u0431\u0438\u0442/\u0441", kbps);
            return string.Format(CultureInfo.InvariantCulture, "{0:0.0} \u041c\u0431\u0438\u0442/\u0441", kbps / 1000.0);
        }
    }

    public sealed class DiagSpeedtestResult
    {
        public bool Available;
        public bool Ok;
        public double DownloadMbps;
        public long TtfbMs;
        public long BytesRead;
        public long ElapsedMs;
        public string Grade = "";
        public string VerdictRu = "";
        public string Error = "";

        public static DiagSpeedtestResult ParseJson(string rawJson)
        {
            var res = new DiagSpeedtestResult();
            if (string.IsNullOrWhiteSpace(rawJson)) return res;
            var obj = DiagJson.Deserialize(rawJson) as Dictionary<string, object>;
            if (obj == null) return res;

            res.Available = true;
            res.Ok = DiagJson.GetBool(obj, "ok", false);
            object rawMbps;
            if (obj.TryGetValue("download_mbps", out rawMbps) && rawMbps != null)
            {
                double parsed;
                if (rawMbps is double) res.DownloadMbps = (double)rawMbps;
                else if (rawMbps is float) res.DownloadMbps = (double)(float)rawMbps;
                else if (rawMbps is int) res.DownloadMbps = (double)(int)rawMbps;
                else if (rawMbps is long) res.DownloadMbps = (double)(long)rawMbps;
                else if (double.TryParse(Convert.ToString(rawMbps, CultureInfo.InvariantCulture), NumberStyles.Any, CultureInfo.InvariantCulture, out parsed))
                    res.DownloadMbps = parsed;
            }
            res.TtfbMs = DiagJson.GetLong(obj, "ttfb_ms", 0L);
            res.BytesRead = DiagJson.GetLong(obj, "bytes_read", 0L);
            res.ElapsedMs = DiagJson.GetLong(obj, "elapsed_ms", 0L);
            res.Grade = DiagJson.GetStr(obj, "grade") ?? "";
            res.VerdictRu = DiagJson.GetStr(obj, "verdict_ru") ?? "";
            res.Error = DiagJson.GetStr(obj, "error") ?? "";
            return res;
        }
    }
}
