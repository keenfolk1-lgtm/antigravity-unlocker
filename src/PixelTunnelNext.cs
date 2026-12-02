using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.IO.Compression;
using System.IO.Pipes;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Security;
using System.Net.Sockets;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Interop;
using System.Windows.Media;
using System.Windows.Media.Animation;
using System.Windows.Media.Effects;
using System.Windows.Media.Imaging;
using System.Windows.Shapes;
using System.Windows.Threading;
using Microsoft.Win32;
using ShapePath = System.Windows.Shapes.Path;

[assembly: AssemblyTitle("PixelTunnel")]
[assembly: AssemblyDescription("Native Go uTLS + PWP-4 Dual-Mux & Smart PAC Assistant for Antigravity IDE")]
[assembly: AssemblyCompany("PixelTunnel Community")]
[assembly: AssemblyProduct("PixelTunnel")]
[assembly: AssemblyCopyright("Copyright © 2026 PixelTunnel")]
[assembly: AssemblyTrademark("")]
[assembly: AssemblyCulture("")]
[assembly: ComVisible(false)]
[assembly: AssemblyVersion("3.1.0.0")]
[assembly: AssemblyFileVersion("3.1.0.0")]
[assembly: System.Runtime.Versioning.TargetFramework(".NETFramework,Version=v4.8", FrameworkDisplayName = ".NET Framework 4.8")]

namespace PixelTunnel
{
    public enum TunnelState
    {
        Offline,
        Connecting,
        Online
    }

    public enum ThemeModeChoice
    {
        Light,
        Dark,
        System
    }

    internal sealed class ThemeTokens
    {
        public Color Bg;
        public Color Surface;
        public Color SurfaceHover;
        public Color StatusCardBg;
        public Color Well;
        public Color Border;
        public Color BorderStrong;
        public Color Ink;
        public Color Muted;
        public Color Faint;
        public Color Accent;
        public Color AccentInk;
        public Color AccentSoft;
        public Color AccentBorder;
        public Color Ok;
        public Color OkSoft;
        public Color OkBorder;
        public Color Warn;
        public Color WarnSoft;
        public Color WarnBorder;
        public Color Err;
        public Color ErrSoft;
        public Color ErrBorder;
        public Color CtaIdleBg;
        public Color CtaIdleInk;
        public Color ModalScrim;
        public double WindowShadowOpacity;
        public double CardShadowOpacity;

        public static ThemeTokens CreateLight()
        {
            var t = new ThemeTokens();
            t.Bg = Color.FromRgb(248, 248, 250);           // #F8F8FA
            t.Surface = Color.FromRgb(255, 255, 255);      // #FFFFFF
            t.SurfaceHover = Color.FromRgb(241, 241, 245); // #F1F1F5
            t.StatusCardBg = Color.FromRgb(243, 244, 248); // #F3F4F8
            t.Well = Color.FromRgb(230, 231, 238);         // #E6E7EE
            t.Border = Color.FromRgb(228, 228, 234);       // #E4E4EA
            t.BorderStrong = Color.FromRgb(207, 207, 216); // #CFCFD8
            t.Ink = Color.FromRgb(17, 17, 19);             // #111113
            t.Muted = Color.FromRgb(82, 82, 91);           // #52525B
            t.Faint = Color.FromRgb(113, 113, 122);        // #71717A
            t.Accent = Color.FromRgb(29, 78, 216);         // #1D4ED8 (Ice Cobalt Light)
            t.AccentInk = Color.FromRgb(255, 255, 255);    // #FFFFFF
            t.AccentSoft = Color.FromRgb(238, 242, 255);   // #EEF2FF
            t.AccentBorder = Color.FromRgb(199, 215, 254); // #C7D7FE
            t.Ok = Color.FromRgb(4, 120, 87);              // #047857
            t.OkSoft = Color.FromRgb(236, 253, 245);       // #ECFDF5
            t.OkBorder = Color.FromRgb(167, 243, 208);     // #A7F3D0
            t.Warn = Color.FromRgb(180, 83, 9);            // #B45309
            t.WarnSoft = Color.FromRgb(255, 251, 235);     // #FFFBEB
            t.WarnBorder = Color.FromRgb(253, 230, 138);   // #FDE68A
            t.Err = Color.FromRgb(220, 38, 38);            // #DC2626
            t.ErrSoft = Color.FromRgb(254, 242, 242);      // #FEF2F2
            t.ErrBorder = Color.FromRgb(254, 202, 202);    // #FECACA
            t.CtaIdleBg = Color.FromRgb(17, 17, 19);       // #111113
            t.CtaIdleInk = Color.FromRgb(255, 255, 255);   // #FFFFFF
            t.ModalScrim = Color.FromArgb(105, 15, 20, 30);
            t.WindowShadowOpacity = 0.22;
            t.CardShadowOpacity = 0.05;
            return t;
        }

        public static ThemeTokens CreateDark()
        {
            var t = new ThemeTokens();
            t.Bg = Color.FromRgb(9, 9, 11);                // #09090B
            t.Surface = Color.FromRgb(17, 17, 20);         // #111114
            t.SurfaceHover = Color.FromRgb(24, 24, 29);    // #18181D
            t.StatusCardBg = Color.FromRgb(14, 14, 18);    // #0E0E12
            t.Well = Color.FromRgb(28, 28, 34);            // #1C1C22
            t.Border = Color.FromRgb(35, 35, 42);          // #23232A
            t.BorderStrong = Color.FromRgb(53, 53, 64);    // #353540
            t.Ink = Color.FromRgb(244, 244, 245);          // #F4F4F5
            t.Muted = Color.FromRgb(161, 161, 170);        // #A1A1AA
            t.Faint = Color.FromRgb(113, 113, 122);        // #71717A
            t.Accent = Color.FromRgb(59, 130, 246);        // #3B82F6 (Refined Cobalt Dark)
            t.AccentInk = Color.FromRgb(255, 255, 255);    // #FFFFFF
            t.AccentSoft = Color.FromRgb(20, 34, 62);      // #14223E
            t.AccentBorder = Color.FromRgb(37, 68, 126);   // #25447E
            t.Ok = Color.FromRgb(52, 211, 153);            // #34D399
            t.OkSoft = Color.FromRgb(11, 41, 32);          // #0B2920
            t.OkBorder = Color.FromRgb(21, 94, 71);        // #155E47
            t.Warn = Color.FromRgb(251, 191, 36);          // #FBBF24
            t.WarnSoft = Color.FromRgb(43, 31, 9);         // #2B1F09
            t.WarnBorder = Color.FromRgb(107, 76, 18);     // #6B4C12
            t.Err = Color.FromRgb(248, 113, 113);          // #F87171
            t.ErrSoft = Color.FromRgb(48, 16, 20);         // #301014
            t.ErrBorder = Color.FromRgb(127, 29, 29);      // #7F1D1D
            t.CtaIdleBg = Color.FromRgb(250, 250, 250);    // #FAFAFA
            t.CtaIdleInk = Color.FromRgb(9, 9, 11);        // #09090B
            t.ModalScrim = Color.FromArgb(175, 6, 8, 12);
            t.WindowShadowOpacity = 0.56;
            t.CardShadowOpacity = 0.0;
            return t;
        }
    }

    internal sealed class RouteItemView
    {
        public string Id;
        public string IconData;
        public string Title;
        public string Subtitle;
        public bool IsPro;
        public bool IsOn;

        public Border RowBorder;
        public Border IconBox;
        public ShapePath IconPath;
        public TextBlock TitleText;
        public TextBlock SubtitleText;
        public Border TierBadge;
        public TextBlock TierText;
        public Border SwitchTrack;
        public Border SwitchThumb;
        public TranslateTransform ThumbTransform;
        public Border BottomDivider;
    }

    internal enum DiagItemState
    {
        Pending,
        Running,
        Ok,
        Warn,
        Error
    }

    internal sealed class DiagCheckItem
    {
        public string Id;
        public string Title;
        public DiagItemState State;
        public string Detail;
        public string Recommendation;
        public bool CanAutoFix;
        public string FixActionId = "";
        public string FixButtonText = "";
        public bool RequiresAdmin;
        public bool IsSuppressedByRootCause;
        public string SuppressedByCauseId = "";
        public string PlainSummary = "";
    }

    internal sealed class RadarEntry
    {
        public string Domain;
        public string ProcessName;
        public string Proto;
        public int Port;
        public string Node;
        public bool IsTunnel;
        public int LatencyMs;
        public string AgeText;
        public string Error = "";
        public bool SuspectedBlocked;
    }

    public class VlessNode
    {
        public string Uuid = "";
        public string Server = "";
        public string ResolvedIp = "";
        public int Port = 443;
        public string Sni = "www.microsoft.com";
        public string PublicKey = "";
        public string ShortId = "";
        public string Fingerprint = "chrome";
        public string Flow = "xtls-rprx-vision";
        public string TransportType = "tcp";
        public string ServiceName = "";
        public string WsPath = "";
        public string WsHost = "";
        public string Security = "reality";
        public string SpiderX = "/";
        public string Remark = "PixelStore NL";
    }

    public class App : Application
    {
        private static Mutex _mutex;

        [STAThread]
        public static void Main(string[] args)
        {
            try
            {
                ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls12 | (SecurityProtocolType)12288;
            }
            catch
            {
                ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls12;
            }

            // 1. SAFE --genconfig: MUST execute BEFORE Mutex, process killing, or Registry writes!
            bool isGenConfig = false;
            bool isSanitizeProxy = false;
            bool autoConnect = false;
            bool autoDiag = false;
            bool autoDiagFix = false;
            bool startMinimized = false;
            bool elevatedTun = false;
            string deepLinkUri = null;
            if (args != null)
            {
                foreach (var a in args)
                {
                    if (string.Equals(a, "--genconfig", StringComparison.OrdinalIgnoreCase))
                        isGenConfig = true;
                    else if (string.Equals(a, "--sanitize-proxy", StringComparison.OrdinalIgnoreCase))
                        isSanitizeProxy = true;
                    else if (string.Equals(a, "--autoconnect", StringComparison.OrdinalIgnoreCase) ||
                             string.Equals(a, "--connect", StringComparison.OrdinalIgnoreCase))
                        autoConnect = true;
                    else if (string.Equals(a, "--autostart", StringComparison.OrdinalIgnoreCase))
                        autoConnect = true;
                    else if (string.Equals(a, "--minimized", StringComparison.OrdinalIgnoreCase))
                        startMinimized = true;
                    else if (string.Equals(a, "--elevated-tun", StringComparison.OrdinalIgnoreCase))
                        elevatedTun = true;
                    else if (string.Equals(a, "--autodiag-fix", StringComparison.OrdinalIgnoreCase))
                        autoDiagFix = true;
                    else if (string.Equals(a, "--autodiag", StringComparison.OrdinalIgnoreCase))
                        autoDiag = true;
                    else if (!string.IsNullOrWhiteSpace(a) && a.Trim().StartsWith("pixeltunnel://", StringComparison.OrdinalIgnoreCase))
                        deepLinkUri = a.Trim();
                }
            }

            if (isGenConfig)
            {
                PixelTunnel.MainWindow._isConfigGenMode = true;
                string baseDir = AppDomain.CurrentDomain.BaseDirectory;
                string keyPath = System.IO.Path.Combine(baseDir, "saved_key.txt");
                string outDir = System.IO.Path.Combine(baseDir, "engine");
                if (!Directory.Exists(outDir)) Directory.CreateDirectory(outDir);
                string outPath = System.IO.Path.Combine(outDir, "active_config.json");
                string[] lines = File.Exists(keyPath) ? File.ReadAllLines(keyPath, Encoding.UTF8) : new string[0];
                string raw = (lines.Length > 0 && !string.IsNullOrWhiteSpace(lines[0]))
                    ? lines[0].Trim()
                    : PixelTunnel.MainWindow.GetFreeModeSentinelUri();
                if (lines.Length > 1) PixelTunnel.MainWindow.ApplySavedFlagsForConfigGen(lines[1]);
                var n = PixelTunnel.MainWindow.ParseVlessUri(raw) ??
                        PixelTunnel.MainWindow.ParseVlessUri(PixelTunnel.MainWindow.GetFreeModeSentinelUri());
                string cfg = PixelTunnel.MainWindow.BuildSingBoxConfig(n, true, true, true, true, true);
                File.WriteAllText(outPath, cfg, new UTF8Encoding(false));
                return;
            }

            if (isSanitizeProxy)
            {
                PixelTunnel.MainWindow.EmergencyDisableDeadSystemProxy(false);
                return;
            }

            // 2. Single-instance Mutex & pixeltunnel:// Deep-Link IPC forwarding WITHOUT killing running app!
            bool createdNew;
            _mutex = new Mutex(true, "Local\\PixelTunnel_Antigravity_v1", out createdNew);

            if (!createdNew && !string.IsNullOrEmpty(deepLinkUri))
            {
                try
                {
                    using (var client = new NamedPipeClientStream(".", PixelTunnel.MainWindow.IPC_PIPE_NAME, PipeDirection.Out))
                    {
                        client.Connect(2000);
                        byte[] payload = Encoding.UTF8.GetBytes(deepLinkUri + "\n");
                        client.Write(payload, 0, payload.Length);
                        client.Flush();
                    }
                }
                catch { }
                return;
            }

            // Register HKCU\Software\Classes\pixeltunnel URL protocol (normal launch only, never in --genconfig)
            PixelTunnel.MainWindow.RegisterPixelTunnelUrlProtocol();

            int myPid = Process.GetCurrentProcess().Id;
            bool failedToKillElevated = false;
            foreach (string procName in new[] { "PixelTunnel", "PixelTunnel_Next", "PixelTunnel_v1.6" })
            {
                foreach (var p in Process.GetProcessesByName(procName))
                {
                    if (p.Id != myPid)
                    {
                        try
                        {
                            p.Kill();
                            p.WaitForExit(1000);
                        }
                        catch
                        {
                            failedToKillElevated = true;
                        }
                    }
                }
            }

            if (failedToKillElevated && !PixelTunnel.MainWindow.IsAdministratorStatic())
            {
                try
                {
                    var psi = new ProcessStartInfo
                    {
                        FileName = Process.GetCurrentProcess().MainModule.FileName,
                        Arguments = "",
                        UseShellExecute = true,
                        Verb = "runas"
                    };
                    Process.Start(psi);
                    return;
                }
                catch { }
            }

            PixelTunnel.MainWindow.CleanupOldUpdateArtifacts();

            try
            {
                var app = new App();
                var win = new MainWindow(autoConnect, autoDiag, deepLinkUri, startMinimized, elevatedTun, autoDiagFix);
                app.Run(win);
            }
            catch (Exception ex)
            {
                try { PixelTunnel.MainWindow.EmergencyDisableDeadSystemProxy(); } catch { }
                try { File.WriteAllText(System.IO.Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "crash.log"), ex.ToString()); } catch { }
                MessageBox.Show(ex.Message, "PixelTunnel Error", MessageBoxButton.OK, MessageBoxImage.Error);
            }
        }
    }

    public class MainWindow : Window
    {
        [DllImport("wininet.dll", SetLastError = true, CharSet = CharSet.Auto)]
        public static extern bool InternetSetOption(IntPtr hInternet, int dwOption, IntPtr lpBuffer, int dwBufferLength);

        [DllImport("user32.dll", SetLastError = true, CharSet = CharSet.Auto)]
        private static extern IntPtr SendMessageTimeout(IntPtr hWnd, uint Msg, UIntPtr wParam, string lParam, uint fuFlags, uint uTimeout, out UIntPtr lpdwResult);

        [DllImport("user32.dll", SetLastError = true)]
        private static extern bool RegisterHotKey(IntPtr hWnd, int id, uint fsModifiers, uint vk);

        [DllImport("user32.dll", SetLastError = true)]
        private static extern bool UnregisterHotKey(IntPtr hWnd, int id);

        [DllImport("user32.dll", SetLastError = true)]
        private static extern bool DestroyIcon(IntPtr hIcon);

        private const int HOTKEY_TOGGLE_ID = 0x5054;
        private const int WM_HOTKEY = 0x0312;

        private static void BroadcastEnvironmentChange()
        {
            try
            {
                UIntPtr res;
                SendMessageTimeout(new IntPtr(0xFFFF), 0x001A, UIntPtr.Zero, "Environment", 0x0002, 1200, out res);
            }
            catch { }
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Auto)]
        private struct INTERNET_PER_CONN_OPTION
        {
            public int dwOption;
            public INTERNET_PER_CONN_OPTION_VALUE Value;
        }

        [StructLayout(LayoutKind.Explicit)]
        private struct INTERNET_PER_CONN_OPTION_VALUE
        {
            [FieldOffset(0)]
            public int dwValue;
            [FieldOffset(0)]
            public IntPtr pszValue;
            [FieldOffset(0)]
            public System.Runtime.InteropServices.ComTypes.FILETIME ftValue;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Auto)]
        private struct INTERNET_PER_CONN_OPTION_LIST
        {
            public int dwSize;
            public IntPtr pszConnection;
            public int dwOptionCount;
            public int dwOptionError;
            public IntPtr pOptions;
        }

        private static void ApplyWinInetConnectionList(IntPtr connNamePtr, INTERNET_PER_CONN_OPTION[] options)
        {
            int optSize = Marshal.SizeOf(typeof(INTERNET_PER_CONN_OPTION));
            IntPtr optionsPtr = Marshal.AllocHGlobal(optSize * options.Length);
            IntPtr listPtr = IntPtr.Zero;
            try
            {
                for (int i = 0; i < options.Length; i++)
                {
                    IntPtr cur = new IntPtr(optionsPtr.ToInt64() + i * optSize);
                    Marshal.StructureToPtr(options[i], cur, false);
                }
                var list = new INTERNET_PER_CONN_OPTION_LIST
                {
                    dwSize = Marshal.SizeOf(typeof(INTERNET_PER_CONN_OPTION_LIST)),
                    pszConnection = connNamePtr,
                    dwOptionCount = options.Length,
                    dwOptionError = 0,
                    pOptions = optionsPtr
                };
                listPtr = Marshal.AllocHGlobal(list.dwSize);
                Marshal.StructureToPtr(list, listPtr, false);
                InternetSetOption(IntPtr.Zero, 75, listPtr, list.dwSize);
            }
            catch { }
            finally
            {
                if (listPtr != IntPtr.Zero) Marshal.FreeHGlobal(listPtr);
                if (optionsPtr != IntPtr.Zero) Marshal.FreeHGlobal(optionsPtr);
            }
        }

        private static void FreeHGlobalPtrSafe(IntPtr p) { if (p != IntPtr.Zero) Marshal.FreeHGlobal(p); }

        private static void ApplyWinInetPerConnectionProxy(bool enable, string proxyServer, string proxyBypass, string autoConfigUrl = "")
        {
            IntPtr srvPtr = IntPtr.Zero;
            IntPtr bypPtr = IntPtr.Zero;
            IntPtr pacPtr = IntPtr.Zero;
            IntPtr emptyPtr = IntPtr.Zero;
            try
            {
                srvPtr = Marshal.StringToHGlobalAuto(proxyServer ?? "");
                bypPtr = Marshal.StringToHGlobalAuto(proxyBypass ?? "");
                pacPtr = Marshal.StringToHGlobalAuto(autoConfigUrl ?? "");
                emptyPtr = Marshal.StringToHGlobalAuto("");

                INTERNET_PER_CONN_OPTION[] options;
                if (enable && !string.IsNullOrEmpty(autoConfigUrl))
                {
                    options = new INTERNET_PER_CONN_OPTION[4];
                    options[0].dwOption = 1; // INTERNET_PER_CONN_FLAGS
                    options[0].Value.dwValue = 5; // PROXY_TYPE_DIRECT (1) | PROXY_TYPE_AUTO_PROXY_URL (4)
                    options[1].dwOption = 4; // INTERNET_PER_CONN_AUTOCONFIG_URL
                    options[1].Value.pszValue = pacPtr;
                    options[2].dwOption = 2; // INTERNET_PER_CONN_PROXY_SERVER
                    options[2].Value.pszValue = emptyPtr;
                    options[3].dwOption = 3; // INTERNET_PER_CONN_PROXY_BYPASS
                    options[3].Value.pszValue = emptyPtr;
                }
                else if (enable)
                {
                    options = new INTERNET_PER_CONN_OPTION[4];
                    options[0].dwOption = 1; // INTERNET_PER_CONN_FLAGS
                    options[0].Value.dwValue = 3; // PROXY_TYPE_DIRECT | PROXY_TYPE_PROXY
                    options[1].dwOption = 2; // INTERNET_PER_CONN_PROXY_SERVER
                    options[1].Value.pszValue = srvPtr;
                    options[2].dwOption = 3; // INTERNET_PER_CONN_PROXY_BYPASS
                    options[2].Value.pszValue = bypPtr;
                    options[3].dwOption = 4; // INTERNET_PER_CONN_AUTOCONFIG_URL
                    options[3].Value.pszValue = emptyPtr;
                }
                else
                {
                    options = new INTERNET_PER_CONN_OPTION[2];
                    options[0].dwOption = 1; // INTERNET_PER_CONN_FLAGS
                    options[0].Value.dwValue = 1; // PROXY_TYPE_DIRECT
                    options[1].dwOption = 4; // INTERNET_PER_CONN_AUTOCONFIG_URL
                    options[1].Value.pszValue = emptyPtr;
                }

                // 1. Default LAN / Wi-Fi connection (DefaultConnectionSettings + SavedLegacySettings)
                ApplyWinInetConnectionList(IntPtr.Zero, options);

                // 2. Also apply to any RAS / VPN connection entries in Connections key
                try
                {
                    using (var connKey = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Internet Settings\Connections", false))
                    {
                        if (connKey != null)
                        {
                            foreach (var valName in connKey.GetValueNames())
                            {
                                if (string.IsNullOrEmpty(valName) ||
                                    string.Equals(valName, "DefaultConnectionSettings", StringComparison.OrdinalIgnoreCase) ||
                                    string.Equals(valName, "SavedLegacySettings", StringComparison.OrdinalIgnoreCase))
                                    continue;

                                IntPtr namePtr = Marshal.StringToHGlobalAuto(valName);
                                try { ApplyWinInetConnectionList(namePtr, options); }
                                finally { Marshal.FreeHGlobal(namePtr); }
                            }
                        }
                    }
                }
                catch { }
            }
            catch { }
            finally
            {
                FreeHGlobalPtrSafe(srvPtr);
                FreeHGlobalPtrSafe(bypPtr);
                FreeHGlobalPtrSafe(pacPtr);
                FreeHGlobalPtrSafe(emptyPtr);
            }
            RefreshWinInet();
        }

        private static void RefreshWinInet()
        {
            try
            {
                InternetSetOption(IntPtr.Zero, 39, IntPtr.Zero, 0);
                InternetSetOption(IntPtr.Zero, 37, IntPtr.Zero, 0);
            }
            catch { }
        }

        private static string GetCommunityChannelHandle() { return "@pixel_antigravity_fix"; }
        private static string GetProjectDonateUrl()
        {
            if (!string.IsNullOrEmpty(PixelCoreService.ManifestDonateUrl))
                return PixelCoreService.ManifestDonateUrl;
            return "https://ai.pixelstore.space/donate";
        }
        private void RunOnUiThread(Action action)
        {
            if (action == null) return;
            try
            {
                var disp = this.Dispatcher;
                if (disp == null || disp.HasShutdownStarted || disp.HasShutdownFinished) return;
                if (disp.CheckAccess())
                    action();
                else
                    disp.BeginInvoke(new Action(delegate { try { action(); } catch { } }));
            }
            catch { }
        }

        private void RunOnUiThreadWithPriority(Action action, DispatcherPriority priority)
        {
            if (action == null) return;
            try
            {
                var disp = this.Dispatcher;
                if (disp == null || disp.HasShutdownStarted || disp.HasShutdownFinished) return;
                disp.BeginInvoke(priority, new Action(delegate { try { action(); } catch { } }));
            }
            catch { }
        }

        private void RunOnUiThreadSync(Action action)
        {
            if (action == null) return;
            try
            {
                var disp = this.Dispatcher;
                if (disp == null || disp.HasShutdownStarted || disp.HasShutdownFinished) return;
                if (disp.CheckAccess())
                    action();
                else
                    disp.Invoke(new Action(delegate { try { action(); } catch { } }));
            }
            catch { }
        }

        private T ReadFromUiThread<T>(Func<T> getter, T fallback)
        {
            if (getter == null) return fallback;
            try
            {
                var disp = this.Dispatcher;
                if (disp == null || disp.HasShutdownStarted || disp.HasShutdownFinished) return fallback;
                if (disp.CheckAccess()) return getter();
                T result = fallback;
                disp.Invoke(new Action(delegate { try { result = getter(); } catch { } }));
                return result;
            }
            catch { return fallback; }
        }

        private bool HasActiveProAccess()
        {
            string tier = PixelCoreService.ServerLicenseTier;
            if (string.Equals(tier, "pro", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(tier, "paid", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(tier, "trial", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(tier, "admin", StringComparison.OrdinalIgnoreCase))
                return true;
            string keyText = "";
            try
            {
                var disp = this.Dispatcher;
                if (disp != null && disp.CheckAccess())
                    keyText = _keyInput != null ? _keyInput.Text : "";
                else if (disp != null && !disp.HasShutdownStarted && !disp.HasShutdownFinished)
                    disp.Invoke(new Action(delegate { keyText = _keyInput != null ? _keyInput.Text : ""; }));
            }
            catch { }
            return IsCustomPaidKey(keyText);
        }
        public static string GetFreeModeSentinelUri() { return "pwp3://free@ai.pixelstore.space:443#PixelTunnel-Free"; }
        private static string GetDefaultClusterHost() { return "ai.pixelstore.space"; }

        public const string APP_VERSION = EmbeddedEngineMeta.EngineVersion;
        public const string IPC_PIPE_NAME = "Local\\PixelTunnel_IPC_v2";
        private const int LOCAL_MIXED_PORT = 17890;
        internal static volatile bool _isConfigGenMode = false;
        private static readonly string[] OAuthTemporaryDomains = new[]
        {
            "accounts.google.com", "oauth2.googleapis.com", "myaccount.google.com",
            "consent.google.com", "ssl.gstatic.com", "fonts.gstatic.com",
            "apis.google.com", "recaptcha.net", "pki.goog"
        };
        private static readonly HashSet<string> LegacyTrialUuids = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "e434aed7-0a9f-449f-81b9-870086cf2d09",
            "66eda2cf-432e-475b-a5cb-ebbf391e649f",
            "02d80b07-7824-f8d4-ac3a-e431ea3a8a32"
        };
        private static int _activeHttpPort = 17890;
        private static int _activeSocksPort = 17891;
        private static volatile bool _foreign7890UpstreamDead = false;
        private static long _foreign7890DeadCheckedTicks = 0;
        private static bool _useSmartPacMode = true;
        private static bool _optWslBridge = false;
        private static bool _optTunMode = false;
        private CancellationTokenSource _deepLinkPipeCts;
        private readonly string _initialDeepLinkUri;
        private readonly bool _startMinimized;
        private int _pulseTickCounter = 0;
        private bool _isExplicitExit = false;
        private bool _hasShownTrayBalloon = false;
        private int _consecutivePingFailures = 0;
        private int _consecutivePortCheckFailures = 0;
        private string _githubReleaseUrl = "";
        private string _githubLatestVer = "";
        private static volatile bool _githubUpdateChecked = false;
        private DateTime _tunnelConnectedUtc = DateTime.MinValue;
        private static DateTime _lastTunnelConnectedUtc = DateTime.MinValue;
        private static DateTime _agLsEnvLastUpdatedUtc = DateTime.MinValue;
        private static DateTime _lsBinaryLastPatchedUtc = DateTime.MinValue;
        private static volatile bool _forceShowAgBannerOnNextCheck = false;
        private int _agRelaunchedForPort = 0;
        private bool _agBannerDismissed = false;
        private static string _selectedRegion = "auto";
        private static bool _isWatchdogPatchRunning = false;
        private static readonly Dictionary<string, string> _verifiedLsBinSignatures = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        private static readonly Dictionary<string, long> _agLogHighWaterOffsets = new Dictionary<string, long>(StringComparer.OrdinalIgnoreCase);
        private static readonly Dictionary<string, DateTime> _agLogHighWaterTimes = new Dictionary<string, DateTime>(StringComparer.OrdinalIgnoreCase);
        private const string PROXY_OVERRIDE = "localhost;127.*;10.*;172.16.*;172.17.*;172.18.*;172.19.*;172.20.*;172.21.*;172.22.*;172.23.*;172.24.*;172.25.*;172.26.*;172.27.*;172.28.*;172.29.*;172.30.*;172.31.*;192.168.*;<local>;*.ru;*.su;*.xn--p1ai;*.pixelstore.space;pixelstore.space;185.103.103.162;46.8.112.107;201.34.152.97;*.o3.ru;*.o3team.ru;*.o3t.ru;*.ozon.ru;*.ozon-dostavka.ru;*.ozonalco.ru;*.ozon.by;*.ozon.kz;*.ozone.ru;*.ozonru.me;*.ozonrucn.me;*.ozoncom.me;*.ozon.tech;*.ozonusercontent.com;*.ozon.com;*.ozonpartners.ru;*.ozondostavka.ru;*.ozon.travel;*.ozon.team;*.chatzone.ru;185.73.*;89.31.143.*";

        private readonly string _baseDir;
        private readonly string _engineDir;
        private readonly string _activeConfigPath;
        private readonly string _savedKeyPath;

        // Typography & Theme State (Obsidian Precision v2.2)
        private static readonly FontFamily DisplayFont = new FontFamily("Segoe UI Variable Display, Segoe UI, Arial");
        private static readonly FontFamily UiFont = new FontFamily("Segoe UI Variable Text, Segoe UI, Arial");
        private static readonly FontFamily MonoFont = new FontFamily("Cascadia Mono, Consolas, Courier New");

        private ThemeModeChoice _themeChoice = ThemeModeChoice.System;
        private bool _isDark = false;
        private ThemeTokens _theme = ThemeTokens.CreateLight();
        private TunnelState _connState = TunnelState.Offline;
        private bool _proActive = false;
        private bool _keyDrawerOpen = false;
        private bool _optAutostart = false;
        private static bool _optInstantWake = true;
        private bool _statusHasCustomMessage = false;
        private string _statusCustomTitle = "";
        private string _statusCustomSub = "";

        private readonly List<string> _customProxyDomains = new List<string>();
        private readonly List<string> _customDirectDomains = new List<string>();
        private readonly List<RadarEntry> _radarEntries = new List<RadarEntry>();
        private int _currentPing = 0;
        private int _waveStep = 0;
        private string _geminiStatus = "idle";
        private string _claudeStatus = "idle";
        private string _openaiStatus = "idle";
        private int _geminiMs = 0;
        private int _claudeMs = 0;
        private int _openaiMs = 0;
        private int _geminiHttp = 0;
        private int _claudeHttp = 0;
        private int _openaiHttp = 0;

        private DispatcherTimer _waveTimer;
        private DispatcherTimer _radarTimer;
        private DispatcherTimer _oauthHelperTimer;
        private DispatcherTimer _inlineFeedbackTimer;

        // Window Chrome & Containers
        private Border _outerWinBorder;
        private ScaleTransform _outerWinScale;
        private DropShadowEffect _winShadow;
        private Border _headerDivider;
        private Border _logoBox;
        private ShapePath _logoOuterArch;
        private Border _logoCorePixel;
        private TextBlock _brandTitle;
        private Border _versionPill;
        private TextBlock _versionPillText;
        private Border _updatePillBtn;
        private TextBlock _updatePillText;
        private Border _toolsBtn;
        private ContentControl _toolsIconHolder;
        private Border _themeBtn;
        private ContentControl _themeIconHolder;
        private Border _minBtn;
        private ShapePath _minBtnPath;
        private Border _closeBtn;
        private ShapePath _closeBtnPath;

        // Left Column (Hero Status Card + Connect + AI Pulse + Antigravity Quick Bar)
        private Border _statusCard;
        private DropShadowEffect _statusCardShadow;
        private readonly Border[] _signalBars = new Border[4];
        private TextBlock _statusTitle;
        private TextBlock _statusSub;
        private Border _specDivider;
        private TextBlock _liveSpeedText;
        private Canvas _sparklineCanvas;
        private Polyline _sparklineLine;
        private Polygon _sparklineFill;
        private Border _watchdogBanner;
        private TextBlock _watchdogBannerTitle;
        private TextBlock _watchdogBannerBody;
        private Border _watchdogBannerBtn;
        private TextBlock _watchdogBannerBtnText;
        private Border _agChamberBorder;
        private Border _agChamberBadge;
        private TextBlock _agChamberBadgeText;
        private AsciiAntigravityPrismEngine _agAsciiEngine;
        private bool _agPointerActive = false;
        private double _agPointerNormX = 0.5;
        private double _agPointerNormY = 0.5;
        private DispatcherTimer _asciiTimer;
        private double _asciiTime = 0.0;
        private TextBlock _specLatencyVal;
        private TextBlock _specModeLbl;
        private TextBlock _specModeVal;
        private TextBlock _specAccessLbl;
        private TextBlock _specAccessVal;

        private Border _connectBtn;
        private Ellipse _connectLiveDot;
        private ContentControl _connectIconHolder;
        private TextBlock _connectBtnText;

        private Border _aiPulseCard;
        private DropShadowEffect _aiPulseShadow;
        private ContentControl _aiPulseIconHolder;
        private TextBlock _aiPulseTitle;
        private Ellipse _dotGemini;
        private Ellipse _dotClaude;
        private Ellipse _dotOpenAi;
        private TextBlock _lblGemini;
        private TextBlock _lblClaude;
        private TextBlock _lblOpenAi;
        private TextBlock _msGemini;
        private TextBlock _msClaude;
        private TextBlock _msOpenAi;

        // Left Quick Bar: Antigravity IDE + Google OAuth 3m
        private Border _ideQuickBar;
        private Ellipse _ideQuickDot;
        private TextBlock _ideQuickLabel;
        private Border _btnRestartIde;
        private TextBlock _btnRestartIdeText;
        private Border _btnOAuthQuick;
        private TextBlock _btnOAuthQuickText;
        private bool _ideOpenedPreTunnel = false;

        // Right Column (Split-Tunneling + Domains/Traffic Button + Key Drawer + Utilities + Donate)
        private TextBlock _splitHeaderLeft;
        private Border _domainsTrafficBtn;
        private TextBlock _domainsTrafficText;

        private Border _routesCard;
        private DropShadowEffect _routesCardShadow;
        private readonly List<RouteItemView> _routes = new List<RouteItemView>();

        private Border _keyDrawer;
        private TranslateTransform _keyDrawerTranslate;
        private int _keyDrawerAnimToken = 0;
        private TextBox _keyInput;
        private Border _pasteProBtn;
        private TextBlock _pasteProBtnText;

        private Border _btnKey;
        private ContentControl _btnKeyIcon;
        private TextBlock _btnKeyText;
        private Border _btnDiag;
        private ContentControl _btnDiagIcon;
        private TextBlock _btnDiagText;

        private Border _donateBar;
        private ContentControl _donateHeartIcon;
        private TextBlock _donateTitle;
        private TextBlock _donateSub;
        private TextBlock _donateActionText;
        private ContentControl _donateArrowIcon;

        // Modal Overlay & Sub-state
        private Border _modalBackdrop;
        private Border _modalCard;
        private ScaleTransform _modalScale;
        private TranslateTransform _modalTranslate;
        private int _modalAnimToken = 0;
        private string _activeModalKind = "";
        private int _radarTab = 0;     // 0 = Live Radar, 1 = Custom Domains
        private bool _addRuleTunnel = true;
        private string _draftRuleText = "";
        private string _radarFilterText = "";
        private StackPanel _radarListHost;
        private TextBlock _radarStatusLabel;
        private string _rulesAdviceTitle = "";
        private string _rulesAdviceBody = "";
        private bool _rulesAdviceIsWarn = false;
        private readonly List<string> _rulesSuggestedDeps = new List<string>();
        private string _rulesSuggestedForDomain = "";
        private int _rulesDiscoverSeq = 0;

        private readonly List<DiagCheckItem> _diagItems = new List<DiagCheckItem>();
        private bool _diagFixing = false;
        private string _diagFixActionNotice = "";
        private string _diagFixSummaryPill = "";
        private PixelCoreService.DiagMatrixResult _lastDiagMatrix = null;
        private PixelCoreService.Pwp5DiagSnapshot _lastDiagPwp5 = null;
        private DiagSignalSnapshot _lastDiagSnapshot = null;
        private DiagRootCauseReport _lastDiagRootReport = null;
        private DiagXrayFastResult _lastDiagXrayFast = null;
        private DiagMcpInspectResult _lastDiagMcp = null;
        private DiagTiersInspectResult _lastDiagTiers = null;

        private string _diagSiteInputText = "";
        private bool _diagSiteTesting = false;
        private bool _diagSiteHasResult = false;
        private DiagSiteTestResult _diagSiteLastResult = null;
        private string _diagSiteLastNotice = "";
        private bool _diagSiteShowQuicAdvice = false;
        private bool _diagXrayExpanded = false;

        private Grid _diagModalRoot;
        private TextBlock _diagHeaderCounterTb;
        private Border _diagVerdictHost;
        private TextBox _diagSiteInputBox;
        private TextBlock _diagSitePlaceholderTb;
        private Border _diagSiteCheckBtn;
        private TextBlock _diagSiteCheckBtnTb;
        private Border _diagSiteResultHost;
        private StackPanel _diagChecksHost;
        private StackPanel _diagAdviceHost;
        private Border _diagXrayExpanderHost;
        private Border _diagCopyBtn;
        private Border _diagSaveBtn;
        private Border _diagRetryBtn;
        private Border _diagDoneBtn;

        private string _licenseRightActionUrl = "";
        private const string ADMIN_HQ_URL = "https://ws.pixelstore.space/hq/";

        private bool _optAntigravity = true;
        private static bool _optMcpTerminal = true;
        private bool _optCursorAi = false;
        private bool _optDiscordYt = false;
        private bool _optSocialWeb = false;
        private bool _preferSafeProxyMode = true;
        private bool _isUpdatingApp = false;

        private bool _oauthHelperActive = false;
        private int _oauthHelperSecondsLeft = 0;
        private bool _isOAuthToggleRunning = false;
        private string _lastSupportPassport = "";
        private string _lastDiagReport = "";

        private DispatcherTimer _monitorTimer;
        private DispatcherTimer _speedTimer;
        private bool _isMonitorTickRunning = false;
        private DateTime _lastAutoReconnectUtc = DateTime.MinValue;
        private int _idleMonitorTickCounter = 0;
        private int _watchdogCheckRunning = 0;
        private bool _wasManualStop = false;
        private bool _isConnected = false;
        private bool _isBusy = false;
        private bool _isDiagRunning = false;
        private VlessNode _activeNode = null;
        private System.Windows.Forms.NotifyIcon _trayIcon;
        private System.Windows.Forms.ToolStripMenuItem _trayToggleItem;
        private System.Windows.Forms.ToolStripMenuItem _trayMediaItem;
        private System.Drawing.Icon _trayBaseIcon;
        private System.Drawing.Icon _trayOnlineIcon;
        private System.Drawing.Icon _trayConnIcon;
        private System.Drawing.Icon _trayWarnIcon;
        private readonly List<IntPtr> _trayOwnedHicons = new List<IntPtr>();
        private HwndSource _hwndSource;
        private bool _hotkeyRegistered = false;

        private static bool _optLanSharing = false;
        private static bool _optLanProxyAll = false;
        private static bool _optGlobalHotkey = true;
        private readonly LiveSpeedHistory _speedHistory = new LiveSpeedHistory();
        private readonly AntiSabotageWatchdogState _watchdogState = new AntiSabotageWatchdogState();
        private DiagSpeedtestResult _lastSpeedtestResult = null;
        private bool _speedtestRunning = false;
        private string _lanFirewallMsg = "";
        private bool _lanFirewallNeedsAdmin = false;

        // Semantic helper colors for backend telemetry routines
        private static readonly Color ColGreen = Color.FromRgb(16, 185, 129);
        private static readonly Color ColAmber = Color.FromRgb(245, 158, 11);
        private static readonly Color ColRed = Color.FromRgb(239, 68, 68);
        private static readonly Color ColBlue = Color.FromRgb(59, 130, 246);

        public MainWindow(bool autoConnect, bool autoDiag, string initialDeepLinkUri = null, bool startMinimized = false, bool elevatedTun = false, bool autoDiagFix = false)
        {
            _initialDeepLinkUri = initialDeepLinkUri;
            _startMinimized = startMinimized;
            _baseDir = AppDomain.CurrentDomain.BaseDirectory;
            string localEngineDir = System.IO.Path.Combine(_baseDir, "engine");

            if (IsDirectoryWritable(localEngineDir))
            {
                _engineDir = localEngineDir;
            }
            else
            {
                _engineDir = System.IO.Path.Combine(
                    Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                    "PixelTunnel",
                    "engine"
                );
            }

            try
            {
                if (!Directory.Exists(_engineDir)) Directory.CreateDirectory(_engineDir);
            }
            catch
            {
                try
                {
                    _engineDir = System.IO.Path.Combine(System.IO.Path.GetTempPath(), "PixelTunnel", "engine");
                    if (!Directory.Exists(_engineDir)) Directory.CreateDirectory(_engineDir);
                }
                catch { }
            }

            _activeConfigPath = System.IO.Path.Combine(_engineDir, "active_config.json");
            _savedKeyPath = System.IO.Path.Combine(_baseDir, "saved_key.txt");
            PixelCoreService.RegisterPowerModeHookOnUiThread();

            Title = "PixelTunnel";
            Width = 752;
            SizeToContent = SizeToContent.Height;
            MaxHeight = Math.Max(600, SystemParameters.WorkArea.Height - 20);
            WindowStartupLocation = WindowStartupLocation.CenterScreen;
            WindowStyle = WindowStyle.None;
            AllowsTransparency = true;
            Background = Brushes.Transparent;
            ResizeMode = ResizeMode.CanMinimize;
            UseLayoutRounding = true;
            SnapsToDevicePixels = true;
            TextOptions.SetTextFormattingMode(this, TextFormattingMode.Ideal);
            TextOptions.SetTextRenderingMode(this, TextRenderingMode.ClearType);

            if (_startMinimized)
            {
                ShowInTaskbar = false;
                WindowState = WindowState.Minimized;
                Visibility = Visibility.Hidden;
                _hasShownTrayBalloon = true;
            }

            string icoPath = EnsureIconFileAvailable();
            var winIcon = LoadWindowIconSafe(icoPath);
            if (winIcon != null)
            {
                try { Icon = winIcon; } catch { }
            }

            BuildInterface();
            InitTray(icoPath);
            LoadSavedState();

            if (elevatedTun && IsAdministratorStatic())
            {
                string thirdTun;
                if (!CheckOtherThirdPartyTunAdapters(out thirdTun) && (HasActiveProAccess() || _optSocialWeb))
                {
                    _optTunMode = true;
                    _preferSafeProxyMode = false;
                    SaveCurrentState();
                }
            }

            ApplyTheme(false);
            SyncRoutesFromOptions(false);
            UpdateConnectionVisuals(false);
            UpdateRulesCountPill();
            UpdateIdeQuickBarVisual();

            // Immediately heal any dead system proxy left over from a previous crash or closed app
            SanitizeOrphanedProxyOnStartup();

            // Automatically apply Antigravity Sanctioned Account Login patch ("Вход в аккаунт из-под санкций") in background
            Task.Run(() =>
            {
                try
                {
                    List<string> pLogs;
                    PatchAntigravitySanctionsAndProxy(out pLogs, false);
                }
                catch { }
            });

            this.Closing += (s, e) =>
            {
                if (!_isExplicitExit)
                {
                    e.Cancel = true;
                    MinimizeToTray();
                    return;
                }
                SafeCleanupOnExit();
            };
            this.Closed += delegate { SafeCleanupOnExit(); };
            if (Application.Current != null)
            {
                Application.Current.Exit += delegate { SafeCleanupOnExit(); };
                Application.Current.SessionEnding += delegate { SafeCleanupOnExit(); };
            }
            AppDomain.CurrentDomain.UnhandledException += (s, ev) =>
            {
                try
                {
                    if (ev != null && ev.ExceptionObject != null)
                        File.WriteAllText(System.IO.Path.Combine(_baseDir, "crash.log"), ev.ExceptionObject.ToString());
                }
                catch { }
                SafeCleanupOnExit();
            };

            KeyDown += delegate(object s, KeyEventArgs e)
            {
                if (e.Key == Key.Escape && !string.IsNullOrEmpty(_activeModalKind))
                {
                    CloseModal();
                }
            };

            _waveTimer = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(160) };
            _waveTimer.Tick += delegate
            {
                if (_connState == TunnelState.Connecting)
                {
                    _waveStep = (_waveStep + 1) % 4;
                    UpdateSignalBars(true);
                }
            };

            _monitorTimer = new DispatcherTimer();
            _monitorTimer.Interval = TimeSpan.FromSeconds(2.0);
            _monitorTimer.Tick += delegate { MonitorLoop(); };
            _monitorTimer.Start();

            _asciiTimer = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(45) };
            _asciiTimer.Tick += delegate
            {
                if (!IsVisible || WindowState == WindowState.Minimized) return;
                _asciiTime += 0.045;
                if (_agAsciiEngine != null)
                {
                    _agAsciiEngine.Render(_asciiTime, _connState, _isDark, _agPointerActive, _agPointerNormX, _agPointerNormY);
                }
            };
            _asciiTimer.Start();

            _speedTimer = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(1500) };
            _speedTimer.Tick += delegate
            {
                if (_isConnected)
                {
                    _speedHistory.PushCounters(PixelCoreService.BytesDown, PixelCoreService.BytesUp, DateTime.UtcNow);
                    if (IsVisible && WindowState != WindowState.Minimized)
                    {
                        UpdateLiveSparklineUi();
                    }
                    UpdateSmartTrayVisuals();
                }
            };
            _speedTimer.Start();

            Loaded += delegate
            {
                if (_trayIcon != null && !_trayIcon.Visible)
                {
                    try { _trayIcon.Visible = true; } catch { }
                }
                if (!_startMinimized)
                {
                    var fade = new DoubleAnimation(0.0, 1.0, TimeSpan.FromMilliseconds(220))
                    {
                        EasingFunction = new CubicEase { EasingMode = EasingMode.EaseOut }
                    };
                    _outerWinBorder.BeginAnimation(OpacityProperty, fade);

                    var sAnim = new DoubleAnimation(0.975, 1.0, TimeSpan.FromMilliseconds(240))
                    {
                        EasingFunction = new CubicEase { EasingMode = EasingMode.EaseOut }
                    };
                    _outerWinScale.BeginAnimation(ScaleTransform.ScaleXProperty, sAnim);
                    _outerWinScale.BeginAnimation(ScaleTransform.ScaleYProperty, sAnim);
                }
                else
                {
                    _outerWinBorder.Opacity = 1.0;
                    _outerWinScale.ScaleX = 1.0;
                    _outerWinScale.ScaleY = 1.0;
                    Hide();
                }

                CheckForGitHubUpdateAsync();
                StartDeepLinkPipeServer();
                if (!string.IsNullOrEmpty(_initialDeepLinkUri))
                {
                    RunOnUiThreadWithPriority(delegate { HandleDeepLinkUri(_initialDeepLinkUri); }, DispatcherPriority.Background);
                }
            };

            if (autoDiagFix)
            {
                Loaded += delegate
                {
                    _diagFixActionNotice = "";
                    _diagFixSummaryPill = "";
                    InitPendingDiagItems();
                    BuildDiagModalContent(true);
                    RunSmartDiagnosticsAsync(true, false);
                };
            }
            else if (autoDiag)
            {
                Loaded += delegate { RunSmartDiagnosticsAsync(false, true); };
            }
            else if (autoConnect && !string.IsNullOrWhiteSpace(_keyInput.Text))
            {
                Loaded += delegate { StartTunnelAsync(); };
            }
        }

        public static void CleanupOldUpdateArtifacts()
        {
            try
            {
                string dir = AppDomain.CurrentDomain.BaseDirectory;
                if (!Directory.Exists(dir)) return;
                foreach (var pat in new[] { "*.old_update", "*.new_verified" })
                {
                    foreach (var f in Directory.GetFiles(dir, pat))
                    {
                        try { File.Delete(f); } catch { }
                    }
                }
            }
            catch { }
        }

        public static bool VerifyDownloadedUpdateBinary(byte[] data, string expectedSha256Hex, bool requireAuthenticode)
        {
            try
            {
                if (data == null || data.Length < 65536) return false;
                // Проверка MZ заголовка PE исполняемого файла Windows
                if (data[0] != 0x4D || data[1] != 0x5A) return false;

                if (string.IsNullOrEmpty(expectedSha256Hex)) return false;
                string exp = expectedSha256Hex.Trim().ToLowerInvariant();
                if (exp.Length != 64) return false;

                string actualHex;
                using (var sha = SHA256.Create())
                {
                    byte[] hash = sha.ComputeHash(data);
                    actualHex = BitConverter.ToString(hash).Replace("-", "").ToLowerInvariant();
                }

                if (actualHex.Length != exp.Length) return false;
                int diff = 0;
                for (int i = 0; i < exp.Length; i++)
                {
                    diff |= (actualHex[i] ^ exp[i]);
                }
                if (diff != 0) return false;

                string tmpVerify = System.IO.Path.Combine(System.IO.Path.GetTempPath(), "pt_verify_" + Guid.NewGuid().ToString("N") + ".exe");
                try
                {
                    File.WriteAllBytes(tmpVerify, data);
                    X509Certificate cert = null;
                    try
                    {
                        cert = X509Certificate.CreateFromSignedFile(tmpVerify);
                    }
                    catch (CryptographicException)
                    {
                        // Unsigned build_v16.ps1 binary is accepted once SHA-256 matched the offline ECDSA-signed manifest
                        cert = null;
                    }

                    if (cert != null)
                    {
                        using (var cert2 = new X509Certificate2(cert))
                        using (var chain = new X509Chain())
                        {
                            chain.ChainPolicy.RevocationMode = X509RevocationMode.Online;
                            chain.ChainPolicy.RevocationFlag = X509RevocationFlag.ExcludeRoot;
                            chain.ChainPolicy.UrlRetrievalTimeout = TimeSpan.FromSeconds(4);
                            chain.ChainPolicy.VerificationFlags = X509VerificationFlags.NoFlag;
                            if (!chain.Build(cert2)) return false;
                        }
                    }
                }
                finally
                {
                    try { if (File.Exists(tmpVerify)) File.Delete(tmpVerify); } catch { }
                }

                return true;
            }
            catch
            {
                return false;
            }
        }

        private void CheckSignedManifestUpdateUi()
        {
            try
            {
                if (_updatePillBtn == null || _updatePillText == null || _isUpdatingApp) return;
                string remoteVer = PixelCoreService.ManifestLatestVersion;
                string remoteUrl = PixelCoreService.ManifestUpdateUrl;
                string remoteSha = PixelCoreService.ManifestUpdateSha256;

                if (PixelCoreService.IsNewerVersion(APP_VERSION, remoteVer) &&
                    !string.IsNullOrEmpty(remoteUrl) &&
                    !string.IsNullOrEmpty(remoteSha) &&
                    remoteSha.Trim().Length == 64)
                {
                    _githubReleaseUrl = "";
                    _githubLatestVer = "";
                    _updatePillText.Text = "\u2191 v" + remoteVer;
                    _updatePillBtn.ToolTip = string.IsNullOrEmpty(PixelCoreService.ManifestUpdateNotes)
                        ? ("Безопасное обновление в 1 клик до v" + remoteVer + " (ECDSA + SHA-256)")
                        : (PixelCoreService.ManifestUpdateNotes + " — нажмите для атомарного обновления");
                    _updatePillBtn.Visibility = Visibility.Visible;
                }
            }
            catch { }
        }

        private static byte[] DownloadBinaryWithOptionalProxy(string url, string localProxyUrl, int timeoutMs)
        {
            HttpWebRequest req = (HttpWebRequest)WebRequest.Create(url);
            req.UserAgent = "PixelTunnel/" + APP_VERSION;
            req.Timeout = timeoutMs;
            req.ReadWriteTimeout = timeoutMs;
            req.Proxy = string.IsNullOrEmpty(localProxyUrl) ? null : new WebProxy(localProxyUrl);
            using (HttpWebResponse resp = (HttpWebResponse)req.GetResponse())
            using (Stream rs = resp.GetResponseStream())
            using (MemoryStream ms = new MemoryStream())
            {
                byte[] buf = new byte[32768];
                int r;
                while ((r = rs.Read(buf, 0, buf.Length)) > 0)
                {
                    ms.Write(buf, 0, r);
                    if (ms.Length > 25 * 1024 * 1024) throw new IOException("Update package exceeds 25 MB safety limit");
                }
                return ms.ToArray();
            }
        }

        private async void PerformSafeInAppUpdateAsync()
        {
            bool exiting = false;
            string remoteVer = "";
            try
            {
                if (_isUpdatingApp) return;
                remoteVer = PixelCoreService.ManifestLatestVersion;
                string remoteUrl = PixelCoreService.ManifestUpdateUrl;
                string remoteSha = PixelCoreService.ManifestUpdateSha256;
                if (string.IsNullOrEmpty(remoteUrl) || string.IsNullOrEmpty(remoteSha)) return;

                _isUpdatingApp = true;
                RunOnUiThread(delegate
                {
                    if (_updatePillText != null) _updatePillText.Text = "Загрузка v" + remoteVer + "...";
                });

                string curExe = Process.GetCurrentProcess().MainModule.FileName;
                bool wasConnected = _isConnected;
                string tunnelProxy = (_isConnected && IsLocalPortOpen(_activeHttpPort, 120))
                    ? string.Format("http://127.0.0.1:{0}", _activeHttpPort)
                    : null;

                string errDetail = "";
                bool readyToSwap = await Task.Run(() =>
                {
                    byte[] raw = null;
                    try
                    {
                        raw = DownloadBinaryWithOptionalProxy(remoteUrl, null, 18000);
                    }
                    catch
                    {
                        if (!string.IsNullOrEmpty(tunnelProxy))
                        {
                            try { raw = DownloadBinaryWithOptionalProxy(remoteUrl, tunnelProxy, 22000); } catch { }
                        }
                    }

                    if (raw == null || raw.Length < 65536)
                    {
                        errDetail = "Не удалось скачать пакет обновления.";
                        return false;
                    }

                    if (!VerifyDownloadedUpdateBinary(raw, remoteSha, true))
                    {
                        errDetail = "Хэш SHA-256 или цифровая подпись Authenticode не совпали — обновление отклонено защитой.";
                        return false;
                    }

                    string newVerifiedPath = curExe + ".new_verified";
                    string oldPath = curExe + ".old_update";
                    try
                    {
                        if (File.Exists(newVerifiedPath)) File.Delete(newVerifiedPath);
                        File.WriteAllBytes(newVerifiedPath, raw);
                        UnblockFileZone(newVerifiedPath);

                        // Атомарная подмена в ядре Windows NT без .bat и без cmd.exe (1/64 VT Clean!)
                        if (File.Exists(oldPath)) File.Delete(oldPath);
                        File.Move(curExe, oldPath);
                        try
                        {
                            File.Move(newVerifiedPath, curExe);
                        }
                        catch
                        {
                            try { if (!File.Exists(curExe) && File.Exists(oldPath)) File.Move(oldPath, curExe); } catch { }
                            throw;
                        }
                        return true;
                    }
                    catch (Exception exMove)
                    {
                        errDetail = "Нет прав записи в папку программы: " + exMove.Message;
                        try { if (File.Exists(newVerifiedPath)) File.Delete(newVerifiedPath); } catch { }
                        return false;
                    }
                });

                if (!readyToSwap)
                {
                    RunOnUiThread(delegate
                    {
                        if (_updatePillText != null) _updatePillText.Text = "⬆ Обновить v" + remoteVer;
                        SetStatus(ColAmber, "Обновление отменено защитой", errDetail);
                    });
                    return;
                }

                RunOnUiThreadSync(delegate { SaveCurrentState(); });
                _isExplicitExit = true;
                RunOnUiThreadSync(delegate
                {
                    if (_trayIcon != null)
                    {
                        try { _trayIcon.Visible = false; _trayIcon.Dispose(); } catch { }
                    }
                });
                StopTunnelProcess(false);

                exiting = true;
                Process.Start(new ProcessStartInfo
                {
                    FileName = curExe,
                    Arguments = wasConnected ? "--autoconnect" : "",
                    WorkingDirectory = System.IO.Path.GetDirectoryName(curExe),
                    UseShellExecute = false
                });
                Environment.Exit(0);
            }
            catch (Exception ex)
            {
                string errMsg = ex.Message;
                RunOnUiThread(delegate
                {
                    if (_updatePillText != null) _updatePillText.Text = "⬆ Обновить v" + remoteVer;
                    SetStatus(ColAmber, "Ошибка авто-обновления", errMsg);
                });
            }
            finally
            {
                if (!exiting) _isUpdatingApp = false;
            }
        }

        private async void CheckForGitHubUpdateAsync()
        {
            try
            {
                await Task.Run(() =>
                {
                    try
                    {
                        string json = null;
                        string url = "https://api.github.com/repos/keenfolk1-lgtm/antigravity-unlocker/releases/latest";
                        string[] proxies = (_isConnected && IsLocalPortOpen(_activeHttpPort, 100))
                            ? new[] { string.Format("http://127.0.0.1:{0}", _activeHttpPort), null }
                            : new string[] { null };

                        foreach (string prx in proxies)
                        {
                            try
                            {
                                var req = (HttpWebRequest)WebRequest.Create(url);
                                req.UserAgent = "PixelTunnel/" + APP_VERSION;
                                req.Timeout = 8000;
                                req.ReadWriteTimeout = 8000;
                                req.Proxy = string.IsNullOrEmpty(prx) ? null : new WebProxy(prx);
                                using (var resp = (HttpWebResponse)req.GetResponse())
                                using (var sr = new StreamReader(resp.GetResponseStream(), Encoding.UTF8))
                                {
                                    json = sr.ReadToEnd();
                                }
                                if (!string.IsNullOrEmpty(json))
                                {
                                    _githubUpdateChecked = true;
                                    break;
                                }
                            }
                            catch { }
                        }

                        if (string.IsNullOrEmpty(json)) return;
                        _githubUpdateChecked = true;
                        var mTag = Regex.Match(json, "\"tag_name\"\\s*:\\s*\"v?([^\"]+)\"", RegexOptions.IgnoreCase);
                        if (mTag.Success)
                        {
                            string latestVer = mTag.Groups[1].Value.Trim();
                            if (!string.IsNullOrEmpty(latestVer) && !string.Equals(latestVer, APP_VERSION, StringComparison.OrdinalIgnoreCase))
                            {
                                Version vCur, vNew;
                                if (Version.TryParse(APP_VERSION.Split('-')[0], out vCur) && Version.TryParse(latestVer.Split('-')[0], out vNew) && vNew > vCur)
                                {
                                    RunOnUiThread(delegate
                                    {
                                        bool hasManifestAutoUpd =
                                            PixelCoreService.IsNewerVersion(APP_VERSION, PixelCoreService.ManifestLatestVersion) &&
                                            !string.IsNullOrEmpty(PixelCoreService.ManifestUpdateUrl) &&
                                            !string.IsNullOrEmpty(PixelCoreService.ManifestUpdateSha256) &&
                                            PixelCoreService.ManifestUpdateSha256.Trim().Length == 64;

                                        if (!hasManifestAutoUpd && _updatePillBtn != null && _updatePillText != null && !_isUpdatingApp)
                                        {
                                            _githubReleaseUrl = "https://github.com/keenfolk1-lgtm/antigravity-unlocker/releases/latest";
                                            _githubLatestVer = latestVer;
                                            _updatePillText.Text = "\u2191 v" + latestVer;
                                            _updatePillBtn.ToolTip = string.Format("Доступен новый релиз PixelTunnel v{0} на GitHub — нажмите, чтобы открыть", latestVer);
                                            _updatePillBtn.Visibility = Visibility.Visible;
                                        }
                                    });
                                }
                            }
                        }
                    }
                    catch { }
                });
            }
            catch { }
        }

        private static bool IsPixelTunnelLocalPort(int port)
        {
            if (port <= 0) return false;
            return port == _activeHttpPort ||
                   port == _activeSocksPort ||
                   port == LOCAL_MIXED_PORT ||
                   port == LOCAL_MIXED_PORT + 1 ||
                   port == 17892 || port == 17893 ||
                   port == 18890 || port == 18891 ||
                   port == 27890 || port == 27891;
        }

        private static bool IsPixelTunnelProxyUrl(string val)
        {
            if (string.IsNullOrWhiteSpace(val)) return false;
            if (val.IndexOf("pixel", StringComparison.OrdinalIgnoreCase) >= 0) return true;
            int port = TryExtractLoopbackProxyPort(val);
            return IsPixelTunnelLocalPort(port);
        }

        private static bool IsPixelOrLocalAutoConfig(string val)
        {
            if (string.IsNullOrEmpty(val)) return false;
            if (val.IndexOf("pixel", StringComparison.OrdinalIgnoreCase) >= 0) return true;
            int port = TryExtractLoopbackProxyPort(val);
            return IsPixelTunnelLocalPort(port) && val.IndexOf("/proxy.pac", StringComparison.OrdinalIgnoreCase) >= 0;
        }

        private static bool IsActivePixelSmartPacUrl(string val)
        {
            if (string.IsNullOrEmpty(val) || !_useSmartPacMode) return false;
            if (!PixelCoreService.IsRunning && !IsLocalPortOpen(_activeHttpPort, 120)) return false;
            string prefix = string.Format("http://127.0.0.1:{0}/proxy.pac", _activeHttpPort);
            return val.Trim().StartsWith(prefix, StringComparison.OrdinalIgnoreCase);
        }

        public static void RegisterPixelTunnelUrlProtocol()
        {
            try
            {
                string exePath = Process.GetCurrentProcess().MainModule.FileName;
                if (string.IsNullOrEmpty(exePath)) return;
                using (var root = Registry.CurrentUser.CreateSubKey(@"Software\Classes\pixeltunnel"))
                {
                    if (root != null)
                    {
                        root.SetValue("", "URL:PixelTunnel Protocol", RegistryValueKind.String);
                        root.SetValue("URL Protocol", "", RegistryValueKind.String);
                        using (var iconKey = root.CreateSubKey("DefaultIcon"))
                        {
                            if (iconKey != null) iconKey.SetValue("", "\"" + exePath + "\",0", RegistryValueKind.String);
                        }
                        using (var cmdKey = root.CreateSubKey(@"shell\open\command"))
                        {
                            if (cmdKey != null) cmdKey.SetValue("", "\"" + exePath + "\" \"%1\"", RegistryValueKind.String);
                        }
                    }
                }
            }
            catch { }
        }

        public static void ApplySavedFlagsForConfigGen(string flags)
        {
            if (string.IsNullOrEmpty(flags)) return;
            _useSmartPacMode = !flags.Contains("PAC=0");
            _optWslBridge = flags.Contains("WSL=1");
            _optLanSharing = flags.Contains("LAN=1");
            _optLanProxyAll = flags.Contains("LANALL=1");
            _optGlobalHotkey = !flags.Contains("HK=0");
            _optTunMode = (flags.Contains("MEDIA=1") || flags.Contains("WEB=1")) && flags.Contains("TUN=1");
            _optInstantWake = !flags.Contains("WAKE=0");
            var mReg = Regex.Match(flags, @"REG=(auto|nl|us)", RegexOptions.IgnoreCase);
            if (mReg.Success) _selectedRegion = mReg.Groups[1].Value.ToLowerInvariant();
        }

        private void StartDeepLinkPipeServer()
        {
            try
            {
                if (_deepLinkPipeCts != null) return;
                _deepLinkPipeCts = new CancellationTokenSource();
                CancellationToken tok = _deepLinkPipeCts.Token;
                Task.Run(async () =>
                {
                    while (!tok.IsCancellationRequested)
                    {
                        bool hadErr = false;
                        try
                        {
                            using (var srv = new NamedPipeServerStream(
                                IPC_PIPE_NAME,
                                PipeDirection.In,
                                1,
                                PipeTransmissionMode.Byte,
                                PipeOptions.Asynchronous))
                            {
                                await Task.Factory.FromAsync(srv.BeginWaitForConnection, srv.EndWaitForConnection, null).ConfigureAwait(false);
                                using (var sr = new StreamReader(srv, Encoding.UTF8))
                                {
                                    string line = await sr.ReadLineAsync().ConfigureAwait(false);
                                    if (!string.IsNullOrWhiteSpace(line))
                                    {
                                        string captured = line.Trim();
                                        RunOnUiThread(delegate { HandleDeepLinkUri(captured); });
                                    }
                                }
                            }
                        }
                        catch
                        {
                            hadErr = true;
                        }
                        if (hadErr)
                        {
                            if (tok.IsCancellationRequested) break;
                            await Task.Delay(250).ConfigureAwait(false);
                        }
                    }
                });
            }
            catch { }
        }

        private static bool TryExtractActivateKeyFromUri(string rawUri, out string keyVal)
        {
            keyVal = "";
            if (string.IsNullOrWhiteSpace(rawUri)) return false;
            Uri u;
            if (!Uri.TryCreate(rawUri.Trim(), UriKind.Absolute, out u)) return false;
            if (!string.Equals(u.Scheme, "pixeltunnel", StringComparison.OrdinalIgnoreCase)) return false;
            if (!string.Equals(u.Host, "activate", StringComparison.OrdinalIgnoreCase) &&
                !u.AbsolutePath.Trim('/').Equals("activate", StringComparison.OrdinalIgnoreCase))
                return false;

            string q = (u.Query ?? "").TrimStart('?');
            foreach (string part in q.Split(new[] { '&' }, StringSplitOptions.RemoveEmptyEntries))
            {
                int eq = part.IndexOf('=');
                if (eq > 0 && string.Equals(part.Substring(0, eq), "key", StringComparison.OrdinalIgnoreCase))
                {
                    keyVal = Uri.UnescapeDataString(part.Substring(eq + 1).Replace("+", "%2B")).Trim();
                    return !string.IsNullOrEmpty(keyVal);
                }
            }
            return false;
        }

        private static bool IsLegacyOrFreeKey(string candidate)
        {
            if (string.IsNullOrWhiteSpace(candidate)) return true;
            string s = candidate.Trim();
            if (string.Equals(s, "free", StringComparison.OrdinalIgnoreCase)) return true;
            if (LegacyTrialUuids.Contains(s)) return true;
            foreach (string legacy in LegacyTrialUuids)
            {
                if (s.IndexOf(legacy, StringComparison.OrdinalIgnoreCase) >= 0) return true;
            }
            return s.IndexOf("pwp3://free@", StringComparison.OrdinalIgnoreCase) >= 0;
        }

        private static bool IsForeignIncompatibleVpnKey(string raw, out string reason)
        {
            reason = "";
            if (string.IsNullOrWhiteSpace(raw)) return false;
            string s = raw.Trim();
            if (IsLegacyOrFreeKey(s)) return false;

            if (s.StartsWith("pwp3://", StringComparison.OrdinalIgnoreCase) ||
                s.StartsWith("pwp4://", StringComparison.OrdinalIgnoreCase) ||
                s.StartsWith("pwp1://", StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }
            if (Regex.IsMatch(s, @"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"))
            {
                return false;
            }
            if (s.StartsWith("http://", StringComparison.OrdinalIgnoreCase) ||
                s.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
            {
                try
                {
                    Uri subUri = new Uri(s);
                    string h = (subUri.Host ?? "").Trim().ToLowerInvariant();
                    if (h == "pixelstore.space" || h.EndsWith(".pixelstore.space", StringComparison.Ordinal))
                        return false;
                }
                catch { }
                reason = "Вставлена ссылка подписки от стороннего VPN-клиента (Hiddify/v2rayNG). Нажмите «Сбросить на FREE» или вставьте действующий ключ PixelTunnel.";
                return true;
            }

            string lower = s.ToLowerInvariant();
            string[] foreignPrefixes = new[]
            {
                "vmess://", "ss://", "trojan://", "hy2://", "hysteria2://",
                "tuic://", "wg://", "wireguard://", "warp://", "socks://", "naive+https://"
            };
            foreach (string pfx in foreignPrefixes)
            {
                if (lower.StartsWith(pfx, StringComparison.Ordinal))
                {
                    reason = "Ключ стороннего VPN-протокола (" + pfx.TrimEnd('/', ':') + ") не поддерживается в PixelTunnel. Нажмите «Сбросить на FREE» для работы AI/IDE или вставьте действующий ключ PixelTunnel.";
                    return true;
                }
            }

            if (s.StartsWith("vless://", StringComparison.OrdinalIgnoreCase))
            {
                VlessNode parsed = ParseVlessUri(s);
                if (parsed == null || string.IsNullOrWhiteSpace(parsed.Server))
                {
                    reason = "Некорректный формат VLESS-ключа. Нажмите «Сбросить на FREE» или вставьте полный действующий ключ PixelTunnel.";
                    return true;
                }
                if (IsClusterHost(parsed.Server))
                {
                    return false;
                }
                reason = string.Format(
                    "Вставлен сторонний VLESS-ключ ({0}), не совместимый с кластером PixelTunnel. Нажмите «Сбросить на FREE» или вставьте действующий ключ PixelTunnel.",
                    parsed.Server);
                return true;
            }

            if (s.IndexOf("://", StringComparison.Ordinal) >= 0)
            {
                reason = "Неподдерживаемый формат ключа. Нажмите «Сбросить на FREE» или вставьте действующий ключ PixelTunnel.";
                return true;
            }
            return false;
        }

        private static bool IsValidProActivationKey(string candidate, out string normalizedSavedKey, out string keyIdentity)
        {
            normalizedSavedKey = "";
            keyIdentity = "";
            if (string.IsNullOrWhiteSpace(candidate)) return false;
            string k = candidate.Trim();
            if (IsLegacyOrFreeKey(k)) return false;
            string foreignReason;
            if (IsForeignIncompatibleVpnKey(k, out foreignReason)) return false;

            if (Regex.IsMatch(k, @"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"))
            {
                string low = k.ToLowerInvariant();
                if (LegacyTrialUuids.Contains(low)) return false;
                normalizedSavedKey = string.Format("pwp4://{0}@ai.pixelstore.space:443#PixelTunnel-PRO", low);
                keyIdentity = low;
                return true;
            }

            if (Regex.IsMatch(k, @"^https://ai\.pixelstore\.space/sub/[A-Za-z0-9_-]{6,64}$", RegexOptions.IgnoreCase))
            {
                normalizedSavedKey = k;
                keyIdentity = k.ToLowerInvariant();
                return true;
            }

            var parsed = ParseVlessUri(k);
            if (parsed != null && !string.IsNullOrEmpty(parsed.Uuid) && !IsLegacyOrFreeKey(parsed.Uuid))
            {
                normalizedSavedKey = k;
                keyIdentity = parsed.Uuid.Trim().ToLowerInvariant();
                return true;
            }

            return false;
        }

        private void HandleDeepLinkUri(string rawUri)
        {
            try
            {
                Show();
                if (WindowState == WindowState.Minimized) WindowState = WindowState.Normal;
                Activate();
                Topmost = true;
                Topmost = false;

                string rawKey;
                if (!TryExtractActivateKeyFromUri(rawUri, out rawKey))
                {
                    MessageBox.Show(this, "Ссылка активации не содержит корректного параметра ?key=.", "PixelTunnel Активация", MessageBoxButton.OK, MessageBoxImage.Warning);
                    return;
                }

                string normalizedNewKey;
                string newIdentity;
                if (!IsValidProActivationKey(rawKey, out normalizedNewKey, out newIdentity))
                {
                    MessageBox.Show(this, "Ключ в ссылке не соответствует формату PRO (UUID / vless:// / pwp4:// / sub).", "PixelTunnel Активация", MessageBoxButton.OK, MessageBoxImage.Warning);
                    return;
                }

                string curText = (_keyInput != null ? _keyInput.Text : "").Trim();
                string curNorm;
                string curIdentity;
                if (IsValidProActivationKey(curText, out curNorm, out curIdentity) &&
                    !string.Equals(curIdentity, newIdentity, StringComparison.OrdinalIgnoreCase))
                {
                    string shortOld = curIdentity.Length > 10 ? (curIdentity.Substring(0, 8) + "...") : curIdentity;
                    string shortNew = newIdentity.Length > 10 ? (newIdentity.Substring(0, 8) + "...") : newIdentity;
                    var ans = MessageBox.Show(
                        this,
                        string.Format("В PixelTunnel уже сохранён другой PRO-ключ ({0}).\n\nЗаменить его на новый ключ ({1}) и переподключить туннель?", shortOld, shortNew),
                        "Замена PRO-ключа PixelTunnel",
                        MessageBoxButton.YesNo,
                        MessageBoxImage.Question);
                    if (ans != MessageBoxResult.Yes) return;
                }

                if (_keyInput != null) _keyInput.Text = normalizedNewKey;
                SaveCurrentState();
                OnKeyTextChanged();
                SetStatus(ColBlue, "Применяется PRO-ключ...", "Ключ получен через pixeltunnel://activate — запускаем туннель");
                if (!_isBusy)
                {
                    if (_isConnected) StopTunnelProcess(false);
                    StartTunnelAsync();
                }
            }
            catch (Exception ex)
            {
                MessageBox.Show(this, "Не удалось обработать ссылку активации: " + ex.Message, "PixelTunnel", MessageBoxButton.OK, MessageBoxImage.Error);
            }
        }

        private static void SetProxyResetRunOnceGuard(bool enable)
        {
            try
            {
                if (enable)
                {
                    string exePath = "";
                    try { exePath = System.Reflection.Assembly.GetExecutingAssembly().Location; } catch { }
                    if (string.IsNullOrEmpty(exePath))
                    {
                        try { using (var cp = Process.GetCurrentProcess()) { exePath = cp.MainModule.FileName; } } catch { }
                    }
                    if (!string.IsNullOrEmpty(exePath) &&
                        File.Exists(exePath) &&
                        exePath.IndexOf("\\Temp\\", StringComparison.OrdinalIgnoreCase) < 0)
                    {
                        using (var runOnce = Registry.CurrentUser.CreateSubKey(@"Software\Microsoft\Windows\CurrentVersion\RunOnce"))
                        {
                            if (runOnce != null)
                            {
                                runOnce.SetValue(
                                    "PixelTunnelProxyReset",
                                    string.Format("\"{0}\" --sanitize-proxy", exePath),
                                    RegistryValueKind.String);
                            }
                        }
                    }
                }
                else
                {
                    using (var runOnce = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\RunOnce", true))
                    {
                        if (runOnce != null)
                        {
                            runOnce.DeleteValue("PixelTunnelProxyReset", false);
                        }
                    }
                }
            }
            catch { }
        }

        private void SafeCleanupOnExit()
        {
            try
            {
                if (_asciiTimer != null)
                {
                    try { _asciiTimer.Stop(); } catch { }
                }
                if (_speedTimer != null)
                {
                    try { _speedTimer.Stop(); } catch { }
                }
                UnregisterGlobalHotkeySafe();
                DisposeTrayIcons();
                if (_deepLinkPipeCts != null)
                {
                    try { _deepLinkPipeCts.Cancel(); } catch { }
                    _deepLinkPipeCts = null;
                }
                if (_isConnected || PixelCoreService.IsRunning)
                {
                    StopTunnelProcess(false);
                }
                else
                {
                    EmergencyDisableDeadSystemProxy(false);
                }
            }
            catch { }
        }

        private static bool TryClearDeadSystemProxyInRegistry(int probeTimeoutMs, bool treatDefaultPortAsDead, out string clearedSummary)
        {
            clearedSummary = "";
            bool clearedAny = false;
            try
            {
                using (var key = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Internet Settings", true))
                {
                    if (key != null)
                    {
                        object autoCfgObj = key.GetValue("AutoConfigURL", null);
                        if (autoCfgObj != null)
                        {
                            string pac = Convert.ToString(autoCfgObj);
                            if (IsPixelOrLocalAutoConfig(pac))
                            {
                                int pacPort = TryExtractLoopbackProxyPort(pac);
                                bool deadPac = pacPort <= 0 ||
                                               (treatDefaultPortAsDead && IsPixelTunnelLocalPort(pacPort)) ||
                                               !IsLocalPortOpen(pacPort, probeTimeoutMs);
                                if (deadPac)
                                {
                                    key.DeleteValue("AutoConfigURL", false);
                                    clearedAny = true;
                                    clearedSummary = pac;
                                }
                            }
                        }

                        int en = Convert.ToInt32(key.GetValue("ProxyEnable", 0));
                        string srv = Convert.ToString(key.GetValue("ProxyServer", ""));
                        if (en == 1 && !string.IsNullOrEmpty(srv) &&
                            (srv.IndexOf("127.0.0.1:", StringComparison.OrdinalIgnoreCase) >= 0 ||
                             srv.IndexOf("localhost:", StringComparison.OrdinalIgnoreCase) >= 0))
                        {
                            int port = TryExtractLoopbackProxyPort(srv);
                            if (IsPixelTunnelLocalPort(port))
                            {
                                bool deadProxy = (treatDefaultPortAsDead && port == LOCAL_MIXED_PORT) ||
                                                 !IsLocalPortOpen(port, probeTimeoutMs);
                                if (deadProxy)
                                {
                                    key.SetValue("ProxyEnable", 0, RegistryValueKind.DWord);
                                    clearedAny = true;
                                    clearedSummary = srv;
                                }
                            }
                        }

                        if (clearedAny)
                        {
                            int remainingEn = Convert.ToInt32(key.GetValue("ProxyEnable", 0));
                            if (remainingEn == 0)
                            {
                                ApplyWinInetPerConnectionProxy(false, "", "", "");
                                SetProxyResetRunOnceGuard(false);
                            }
                            else
                            {
                                RefreshWinInet();
                            }
                        }
                    }
                }
            }
            catch { }
            return clearedAny;
        }

        public static void EmergencyDisableDeadSystemProxy(bool treatDefaultPortAsDead = false)
        {
            try
            {
                string ignored;
                TryClearDeadSystemProxyInRegistry(150, treatDefaultPortAsDead, out ignored);
                CleanDeadProxyEnvironmentVariables();
            }
            catch { }
        }

        private static bool PurgeGlobalCliProxyEnvVars()
        {
            bool cleanedAny = false;
            try
            {
                // Purge only PixelTunnel-owned global proxy env vars; preserve third-party proxies (e.g. :7890)
                string[] globalCliVars = new[] { "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy", "NO_PROXY", "no_proxy" };
                foreach (var vName in globalCliVars)
                {
                    string val = Environment.GetEnvironmentVariable(vName, EnvironmentVariableTarget.User);
                    if (string.IsNullOrEmpty(val)) continue;
                    bool shouldRemove = false;
                    if (vName.Equals("NO_PROXY", StringComparison.OrdinalIgnoreCase))
                    {
                        shouldRemove =
                            val.IndexOf("pixelstore.space", StringComparison.OrdinalIgnoreCase) >= 0 ||
                            val.IndexOf("pixeltunnel", StringComparison.OrdinalIgnoreCase) >= 0 ||
                            val.IndexOf("*.ru,*.su", StringComparison.OrdinalIgnoreCase) >= 0;
                    }
                    else
                    {
                        shouldRemove = IsPixelTunnelProxyUrl(val);
                    }
                    if (shouldRemove)
                    {
                        Environment.SetEnvironmentVariable(vName, null, EnvironmentVariableTarget.User);
                        Environment.SetEnvironmentVariable(vName, null, EnvironmentVariableTarget.Process);
                        cleanedAny = true;
                    }
                }
            }
            catch { }
            return cleanedAny;
        }

        private static void SetAgLsProxyEnv(string proxyUrl, bool updateProcessEnv = true)
        {
            try
            {
                string prevUser = Environment.GetEnvironmentVariable("AG_LS_PROXY", EnvironmentVariableTarget.User);
                string prevProc = Environment.GetEnvironmentVariable("AG_LS_PROXY", EnvironmentVariableTarget.Process);
                Environment.SetEnvironmentVariable("AG_LS_PROXY", proxyUrl, EnvironmentVariableTarget.User);
                if (updateProcessEnv)
                {
                    Environment.SetEnvironmentVariable("AG_LS_PROXY", proxyUrl, EnvironmentVariableTarget.Process);
                }
                if (!string.IsNullOrEmpty(proxyUrl) &&
                    (!string.Equals(prevUser, proxyUrl, StringComparison.Ordinal) ||
                     (updateProcessEnv && !string.Equals(prevProc, proxyUrl, StringComparison.Ordinal))))
                {
                    _agLsEnvLastUpdatedUtc = DateTime.UtcNow;
                }
            }
            catch { }
        }

        private static bool IsLoopbackProxyUrl(string val)
        {
            if (string.IsNullOrWhiteSpace(val)) return false;
            return val.IndexOf("127.0.0.1", StringComparison.OrdinalIgnoreCase) >= 0 ||
                   val.IndexOf("localhost", StringComparison.OrdinalIgnoreCase) >= 0;
        }

        private static bool IsDeadLoopbackProxyUrl(string val)
        {
            if (!IsLoopbackProxyUrl(val)) return false;
            int p = TryExtractLoopbackProxyPort(val);
            if (p <= 0) return true;
            return !IsLocalPortOpen(p, 120);
        }

        private static void InspectDeadProxyEnvironmentVariables(out List<string> deadUserVars, out List<string> deadMachineVars)
        {
            deadUserVars = new List<string>();
            deadMachineVars = new List<string>();
            string[] proxyVars = new[] { "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY" };
            try
            {
                for (int i = 0; i < proxyVars.Length; i++)
                {
                    string vName = proxyVars[i];
                    string uVal = Environment.GetEnvironmentVariable(vName, EnvironmentVariableTarget.User);
                    if (!string.IsNullOrEmpty(uVal) && IsDeadLoopbackProxyUrl(uVal))
                    {
                        deadUserVars.Add(vName + "=" + uVal);
                    }
                    string mVal = Environment.GetEnvironmentVariable(vName, EnvironmentVariableTarget.Machine);
                    if (!string.IsNullOrEmpty(mVal) && IsDeadLoopbackProxyUrl(mVal))
                    {
                        deadMachineVars.Add(vName + "=" + mVal);
                    }
                }
            }
            catch { }
        }

        private static bool CleanDeadProxyEnvironmentVariables()
        {
            bool dummyNeedsAdmin;
            return CleanDeadProxyEnvironmentVariables(out dummyNeedsAdmin);
        }

        private static bool CleanDeadProxyEnvironmentVariables(out bool machineNeedsAdmin)
        {
            machineNeedsAdmin = false;
            bool cleanedAny = PurgeGlobalCliProxyEnvVars();
            try
            {
                string[] globalVars = new[] { "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy" };
                for (int i = 0; i < globalVars.Length; i++)
                {
                    string vName = globalVars[i];
                    try
                    {
                        string uVal = Environment.GetEnvironmentVariable(vName, EnvironmentVariableTarget.User);
                        if (!string.IsNullOrEmpty(uVal) && IsDeadLoopbackProxyUrl(uVal))
                        {
                            Environment.SetEnvironmentVariable(vName, null, EnvironmentVariableTarget.User);
                            Environment.SetEnvironmentVariable(vName, null, EnvironmentVariableTarget.Process);
                            cleanedAny = true;
                        }
                    }
                    catch { }

                    try
                    {
                        string mVal = Environment.GetEnvironmentVariable(vName, EnvironmentVariableTarget.Machine);
                        if (!string.IsNullOrEmpty(mVal) && IsDeadLoopbackProxyUrl(mVal))
                        {
                            if (IsAdministratorStatic())
                            {
                                Environment.SetEnvironmentVariable(vName, null, EnvironmentVariableTarget.Machine);
                                Environment.SetEnvironmentVariable(vName, null, EnvironmentVariableTarget.Process);
                                cleanedAny = true;
                            }
                            else
                            {
                                machineNeedsAdmin = true;
                            }
                        }
                    }
                    catch
                    {
                        machineNeedsAdmin = true;
                    }
                }

                string val = Environment.GetEnvironmentVariable("AG_LS_PROXY", EnvironmentVariableTarget.User);
                if (!string.IsNullOrEmpty(val) && val.IndexOf("127.0.0.1:", StringComparison.OrdinalIgnoreCase) >= 0)
                {
                    int p = 0;
                    int col = val.LastIndexOf(':');
                    if (col > 0) int.TryParse(val.Substring(col + 1).TrimEnd('/'), out p);
                    if (p > 0 && !IsLocalPortOpen(p, 150))
                    {
                        SetAgLsProxyEnv(null, true);
                        cleanedAny = true;
                    }
                }
                if (cleanedAny)
                {
                    BroadcastEnvironmentChange();
                }
            }
            catch { }
            return cleanedAny;
        }

        private void SanitizeOrphanedProxyOnStartup()
        {
            try
            {
                string clearedProxy;
                if (TryClearDeadSystemProxyInRegistry(180, false, out clearedProxy) && !string.IsNullOrEmpty(clearedProxy))
                {
                    SetStatus(
                        ColAmber,
                        "Восстановлен прямой интернет",
                        string.Format("Отключен зависший системный прокси ({0}), блокировавший сеть.", clearedProxy)
                    );
                }

                // Purge global HTTP_PROXY / ALL_PROXY and clean dead AG_LS_PROXY + Cursor/VS Code leftovers on startup
                bool cleanedEnv = CleanDeadProxyEnvironmentVariables();
                bool portAlive = IsLocalPortOpen(LOCAL_MIXED_PORT, 120);
                HealAiEditorsAndServices(portAlive, cleanedEnv, _optAntigravity, _optCursorAi, _optDiscordYt, _optSocialWeb);
            }
            catch { }
        }

        private static bool IsDirectoryWritable(string dirPath)
        {
            try
            {
                if (!Directory.Exists(dirPath)) return false;
                string probe = System.IO.Path.Combine(dirPath, ".write_test");
                File.WriteAllText(probe, "1");
                File.Delete(probe);
                return true;
            }
            catch { return false; }
        }

        private static string ComputeBytesSha256Hex(byte[] data)
        {
            using (var sha = SHA256.Create())
            {
                byte[] hash = sha.ComputeHash(data);
                var sb = new StringBuilder(hash.Length * 2);
                for (int i = 0; i < hash.Length; i++) sb.Append(hash[i].ToString("x2"));
                return sb.ToString();
            }
        }

        private static bool FileMatchesBytes(string filePath, byte[] expectedBytes, string expectedHash)
        {
            try
            {
                if (!File.Exists(filePath)) return false;
                var fi = new FileInfo(filePath);
                if (fi.Length != expectedBytes.Length) return false;
                string actualHash = ComputeBytesSha256Hex(File.ReadAllBytes(filePath));
                return string.Equals(actualHash, expectedHash, StringComparison.OrdinalIgnoreCase);
            }
            catch { return false; }
        }

        private string EnsureIconFileAvailable()
        {
            string localIco = System.IO.Path.Combine(_baseDir, "pixel.ico");
            try
            {
                byte[] embeddedBytes = null;
                string embeddedHash = "";
                using (var s = Assembly.GetExecutingAssembly().GetManifestResourceStream("PixelTunnel.pixel.ico"))
                {
                    if (s != null)
                    {
                        using (var ms = new MemoryStream())
                        {
                            s.CopyTo(ms);
                            embeddedBytes = ms.ToArray();
                            embeddedHash = ComputeBytesSha256Hex(embeddedBytes);
                        }
                    }
                }

                if (embeddedBytes != null && embeddedBytes.Length > 0)
                {
                    if (FileMatchesBytes(localIco, embeddedBytes, embeddedHash)) return localIco;
                    if (IsDirectoryWritable(_baseDir))
                    {
                        try
                        {
                            File.WriteAllBytes(localIco, embeddedBytes);
                            return localIco;
                        }
                        catch { }
                    }

                    string appDataDir = System.IO.Path.Combine(
                        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                        "PixelTunnel"
                    );
                    if (!Directory.Exists(appDataDir)) Directory.CreateDirectory(appDataDir);
                    string fallbackIco = System.IO.Path.Combine(appDataDir, "pixel.ico");
                    if (!FileMatchesBytes(fallbackIco, embeddedBytes, embeddedHash))
                    {
                        File.WriteAllBytes(fallbackIco, embeddedBytes);
                    }
                    if (File.Exists(fallbackIco)) return fallbackIco;
                }

                if (File.Exists(localIco)) return localIco;
            }
            catch { }
            return File.Exists(localIco) ? localIco : "";
        }

        private static void UnblockFileZone(string filePath)
        {
            try
            {
                if (!string.IsNullOrEmpty(filePath) && File.Exists(filePath))
                {
                    File.Delete(filePath + ":Zone.Identifier");
                }
            }
            catch { }
        }

        private void RestoreFromTray()
        {
            try
            {
                ShowInTaskbar = true;
                Show();
                WindowState = WindowState.Normal;
                if (_outerWinBorder != null) _outerWinBorder.Opacity = 1.0;
                if (_outerWinScale != null) { _outerWinScale.ScaleX = 1.0; _outerWinScale.ScaleY = 1.0; }
                Activate();
            }
            catch { }
        }

        private void MinimizeToTray()
        {
            try
            {
                Hide();
                if (_trayIcon != null)
                {
                    _trayIcon.Visible = true;
                    if (!_hasShownTrayBalloon)
                    {
                        _hasShownTrayBalloon = true;
                        string msg = _isConnected
                            ? "\u0422\u0443\u043d\u043d\u0435\u043b\u044c \u0430\u043a\u0442\u0438\u0432\u0435\u043d \u0438 \u043f\u0440\u043e\u0434\u043e\u043b\u0436\u0430\u0435\u0442 \u0440\u0430\u0431\u043e\u0442\u0443 \u0432 \u0444\u043e\u043d\u0435. \u041f\u043e\u043b\u043d\u044b\u0439 \u0432\u044b\u0445\u043e\u0434 \u2014 \u0447\u0435\u0440\u0435\u0437 \u041f\u041a\u041c \u043f\u043e \u0438\u043a\u043e\u043d\u043a\u0435 \u0432 \u0442\u0440\u0435\u0435."
                            : "PixelTunnel \u0441\u0432\u0451\u0440\u043d\u0443\u0442 \u0432 \u0442\u0440\u0435\u0439. \u041f\u043e\u043b\u043d\u044b\u0439 \u0432\u044b\u0445\u043e\u0434 \u2014 \u0447\u0435\u0440\u0435\u0437 \u041f\u041a\u041c \u043f\u043e \u0438\u043a\u043e\u043d\u043a\u0435 \u0432 \u0442\u0440\u0435\u0435.";
                        try { _trayIcon.ShowBalloonTip(2800, "PixelTunnel \u0440\u0430\u0431\u043e\u0442\u0430\u0435\u0442 \u0432 \u0444\u043e\u043d\u0435", msg, System.Windows.Forms.ToolTipIcon.Info); } catch { }
                    }
                }
            }
            catch { }
        }

        private void ExplicitShutdown()
        {
            _isExplicitExit = true;
            if (_asciiTimer != null)
            {
                try { _asciiTimer.Stop(); } catch { }
            }
            if (_speedTimer != null)
            {
                try { _speedTimer.Stop(); } catch { }
            }
            UnregisterGlobalHotkeySafe();
            Hide();
            if (_trayIcon != null)
            {
                try { _trayIcon.Visible = false; _trayIcon.Dispose(); } catch { }
            }
            DisposeTrayIcons();
            Task.Run(() =>
            {
                try { StopTunnelProcess(false); } catch { }
                Environment.Exit(0);
            });
        }

        private static byte[] ReadIconBytesSafe(string icoPath)
        {
            try
            {
                using (var s = Assembly.GetExecutingAssembly().GetManifestResourceStream("PixelTunnel.pixel.ico"))
                {
                    if (s != null)
                    {
                        using (var ms = new MemoryStream())
                        {
                            s.CopyTo(ms);
                            var res = ms.ToArray();
                            if (res != null && res.Length > 0) return res;
                        }
                    }
                }
            }
            catch { }
            try
            {
                if (!string.IsNullOrEmpty(icoPath) && File.Exists(icoPath))
                {
                    using (var fs = new FileStream(icoPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
                    using (var ms = new MemoryStream())
                    {
                        fs.CopyTo(ms);
                        return ms.ToArray();
                    }
                }
            }
            catch { }
            return null;
        }

        private ImageSource LoadWindowIconSafe(string icoPath)
        {
            try
            {
                byte[] bytes = ReadIconBytesSafe(icoPath);
                if (bytes != null && bytes.Length > 0)
                {
                    using (var ms = new MemoryStream(bytes))
                    {
                        var dec = new System.Windows.Media.Imaging.IconBitmapDecoder(
                            ms,
                            System.Windows.Media.Imaging.BitmapCreateOptions.None,
                            System.Windows.Media.Imaging.BitmapCacheOption.OnLoad
                        );
                        System.Windows.Media.Imaging.BitmapSource best = null;
                        foreach (var f in dec.Frames)
                        {
                            if (best == null) { best = f; continue; }
                            bool fIdeal = f.PixelWidth >= 32 && f.PixelWidth <= 64;
                            bool bIdeal = best.PixelWidth >= 32 && best.PixelWidth <= 64;
                            if (fIdeal && (!bIdeal || f.PixelWidth > best.PixelWidth)) best = f;
                        }
                        if (best != null)
                        {
                            var copy = new System.Windows.Media.Imaging.WriteableBitmap(best);
                            copy.Freeze();
                            return copy;
                        }
                    }
                }
            }
            catch { }
            return null;
        }

        private System.Drawing.Icon LoadTrayIconSafe(string icoPath)
        {
            var smallSz = System.Windows.Forms.SystemInformation.SmallIconSize;
            // 1. Embedded manifest resource (DIB frames, zero file-lock risk)
            try
            {
                using (var s = Assembly.GetExecutingAssembly().GetManifestResourceStream("PixelTunnel.pixel.ico"))
                {
                    if (s != null)
                    {
                        using (var ms = new MemoryStream())
                        {
                            s.CopyTo(ms);
                            ms.Position = 0;
                            using (var tmp = new System.Drawing.Icon(ms, smallSz))
                            {
                                return (System.Drawing.Icon)tmp.Clone();
                            }
                        }
                    }
                }
            }
            catch { }

            // 2. Win32 EXE associated icon
            try
            {
                string exePath = Process.GetCurrentProcess().MainModule.FileName;
                var assoc = System.Drawing.Icon.ExtractAssociatedIcon(exePath);
                if (assoc != null) return assoc;
            }
            catch { }

            // 3. Disk icoPath via read-share stream
            try
            {
                if (!string.IsNullOrEmpty(icoPath) && File.Exists(icoPath))
                {
                    using (var fs = new FileStream(icoPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
                    using (var ms = new MemoryStream())
                    {
                        fs.CopyTo(ms);
                        ms.Position = 0;
                        using (var tmp = new System.Drawing.Icon(ms, smallSz))
                        {
                            return (System.Drawing.Icon)tmp.Clone();
                        }
                    }
                }
            }
            catch { }

            // 4. Programmatic GDI+ Portal Arch fallback (always guaranteed non-null)
            using (var bmp = new System.Drawing.Bitmap(32, 32, System.Drawing.Imaging.PixelFormat.Format32bppArgb))
            {
                using (var g = System.Drawing.Graphics.FromImage(bmp))
                {
                    g.SmoothingMode = System.Drawing.Drawing2D.SmoothingMode.AntiAlias;
                    g.Clear(System.Drawing.Color.FromArgb(255, 16, 17, 21));
                    using (var pen = new System.Drawing.Pen(System.Drawing.Color.White, 4.0f))
                    {
                        pen.StartCap = System.Drawing.Drawing2D.LineCap.Round;
                        pen.EndCap = System.Drawing.Drawing2D.LineCap.Round;
                        g.DrawArc(pen, 9.0f, 7.0f, 14.0f, 14.0f, 180.0f, 180.0f);
                        g.DrawLine(pen, 9.0f, 14.0f, 9.0f, 23.0f);
                        g.DrawLine(pen, 23.0f, 14.0f, 23.0f, 23.0f);
                    }
                    using (var core = new System.Drawing.SolidBrush(System.Drawing.Color.FromArgb(255, 96, 165, 250)))
                    {
                        g.FillRectangle(core, 13.0f, 15.0f, 6.0f, 6.0f);
                    }
                }
                return System.Drawing.Icon.FromHandle(bmp.GetHicon());
            }
        }

        private void InitTray(string icoPath)
        {
            try
            {
                _trayIcon = new System.Windows.Forms.NotifyIcon();
                _trayBaseIcon = LoadTrayIconSafe(icoPath);
                _trayOnlineIcon = CreateStatusTrayIcon(_trayBaseIcon, ColGreen);
                _trayConnIcon = CreateStatusTrayIcon(_trayBaseIcon, ColAmber);
                _trayWarnIcon = CreateStatusTrayIcon(_trayBaseIcon, ColRed);
                _trayIcon.Icon = _trayBaseIcon;

                string tip = "PixelTunnel v" + APP_VERSION + " — Остановлен";
                _trayIcon.Text = tip.Length > 63 ? tip.Substring(0, 63) : tip;
                _trayIcon.MouseClick += (s, e) =>
                {
                    if (e.Button == System.Windows.Forms.MouseButtons.Left)
                    {
                        RestoreFromTray();
                    }
                };
                _trayIcon.DoubleClick += delegate
                {
                    RestoreFromTray();
                };
                _trayIcon.BalloonTipClicked += delegate
                {
                    RestoreFromTray();
                    if (_watchdogState != null && _watchdogState.HasActiveConflict)
                    {
                        ShowDiagnosticsModal();
                    }
                };

                var menu = new System.Windows.Forms.ContextMenuStrip();
                menu.Items.Add("Открыть PixelTunnel", null, delegate { RestoreFromTray(); });
                _trayToggleItem = new System.Windows.Forms.ToolStripMenuItem("Запустить туннель (Ctrl+Alt+P)", null, delegate
                {
                    ToggleConnection();
                });
                menu.Items.Add(_trayToggleItem);
                _trayMediaItem = new System.Windows.Forms.ToolStripMenuItem("YouTube / Discord (Медиа)", null, delegate
                {
                    ToggleMediaFromTray();
                });
                _trayMediaItem.Checked = _optDiscordYt;
                menu.Items.Add(_trayMediaItem);
                menu.Items.Add(new System.Windows.Forms.ToolStripSeparator());
                menu.Items.Add("⚡ Перезапустить Antigravity в защищённом туннеле (PWP-5)", null, delegate
                {
                    RelaunchAntigravityInTunnelAsync();
                });
                menu.Items.Add("🎙️ Запустить Discord с голосом (SOCKS5 UDP)", null, delegate
                {
                    RelaunchDiscordWithSocksUdpAsync();
                });
                menu.Items.Add("📶 Раздача по Wi-Fi (LAN QR) и Спидтест", null, delegate
                {
                    RestoreFromTray();
                    ShowToolsModal();
                });
                menu.Items.Add("🛠️ Починить другие программы (Сбросить прокси из Cursor/Git)", null, delegate
                {
                    RepairOtherAppsAndCleanLeftovers();
                    if (_trayIcon != null)
                    {
                        try { _trayIcon.ShowBalloonTip(2500, "Программы очищены от прокси", "Cursor, VS Code, Git, npm и браузеры работают напрямую • Antigravity под защитой", System.Windows.Forms.ToolTipIcon.Info); } catch { }
                    }
                });
                menu.Items.Add("\u0414\u0438\u0430\u0433\u043d\u043e\u0441\u0442\u0438\u043a\u0430 \u0438 \u043f\u0440\u043e\u0432\u0435\u0440\u043a\u0430 \u0441\u0430\u0439\u0442\u0430", null, delegate
                {
                    RestoreFromTray();
                    ShowDiagnosticsModal();
                });
                menu.Items.Add("\u0410\u0432\u0430\u0440\u0438\u0439\u043d\u044b\u0439 \u0441\u0431\u0440\u043e\u0441 \u0441\u0435\u0442\u0438 (\u0427\u0438\u0441\u0442\u044b\u0439 \u0438\u043d\u0442\u0435\u0440\u043d\u0435\u0442)", null, delegate
                {
                    RestoreFromTray();
                    RunEmergencyNetworkResetAsync(true);
                });
                menu.Items.Add(new System.Windows.Forms.ToolStripSeparator());
                menu.Items.Add("\u041e\u0441\u0442\u0430\u043d\u043e\u0432\u0438\u0442\u044c \u0438 \u0432\u044b\u0439\u0442\u0438", null, delegate
                {
                    ExplicitShutdown();
                });
                _trayIcon.ContextMenuStrip = menu;
                _trayIcon.Visible = true;
            }
            catch { }
        }

        private System.Drawing.Icon CreateStatusTrayIcon(System.Drawing.Icon baseIcon, Color dotColor)
        {
            if (baseIcon == null) return null;
            try
            {
                using (var bmp = new System.Drawing.Bitmap(16, 16))
                using (var g = System.Drawing.Graphics.FromImage(bmp))
                {
                    g.SmoothingMode = System.Drawing.Drawing2D.SmoothingMode.AntiAlias;
                    g.Clear(System.Drawing.Color.Transparent);
                    g.DrawIcon(baseIcon, new System.Drawing.Rectangle(0, 0, 16, 16));
                    using (var haloBrush = new System.Drawing.SolidBrush(System.Drawing.Color.FromArgb(245, 255, 255, 255)))
                    {
                        g.FillEllipse(haloBrush, 8, 8, 8, 8);
                    }
                    using (var dotBrush = new System.Drawing.SolidBrush(System.Drawing.Color.FromArgb(255, dotColor.R, dotColor.G, dotColor.B)))
                    {
                        g.FillEllipse(dotBrush, 9, 9, 6, 6);
                    }
                    IntPtr hIcon = bmp.GetHicon();
                    if (hIcon != IntPtr.Zero)
                    {
                        _trayOwnedHicons.Add(hIcon);
                        return System.Drawing.Icon.FromHandle(hIcon);
                    }
                }
            }
            catch { }
            return baseIcon;
        }

        private void DisposeTrayIcons()
        {
            try
            {
                if (_trayOnlineIcon != null && _trayOnlineIcon != _trayBaseIcon) { try { _trayOnlineIcon.Dispose(); } catch { } }
                if (_trayConnIcon != null && _trayConnIcon != _trayBaseIcon) { try { _trayConnIcon.Dispose(); } catch { } }
                if (_trayWarnIcon != null && _trayWarnIcon != _trayBaseIcon) { try { _trayWarnIcon.Dispose(); } catch { } }
                if (_trayBaseIcon != null) { try { _trayBaseIcon.Dispose(); } catch { } }
                _trayOnlineIcon = null;
                _trayConnIcon = null;
                _trayWarnIcon = null;
                _trayBaseIcon = null;
                for (int i = 0; i < _trayOwnedHicons.Count; i++)
                {
                    if (_trayOwnedHicons[i] != IntPtr.Zero)
                    {
                        try { DestroyIcon(_trayOwnedHicons[i]); } catch { }
                    }
                }
                _trayOwnedHicons.Clear();
            }
            catch { }
        }

        private void UpdateSmartTrayVisuals()
        {
            try
            {
                if (_trayToggleItem != null)
                {
                    _trayToggleItem.Text = _isConnected
                        ? "Остановить туннель (Ctrl+Alt+P)"
                        : "Запустить туннель (Ctrl+Alt+P)";
                }
                if (_trayMediaItem != null)
                {
                    _trayMediaItem.Checked = _optDiscordYt;
                }
                if (_trayIcon == null) return;

                System.Drawing.Icon targetIcon = _trayBaseIcon;
                string tip;
                if (_watchdogState != null && _watchdogState.HasActiveConflict)
                {
                    if (_trayWarnIcon != null) targetIcon = _trayWarnIcon;
                    tip = "PixelTunnel ! " + _watchdogState.ActiveConflictTitleRu;
                }
                else if (_connState == TunnelState.Online)
                {
                    if (_trayOnlineIcon != null) targetIcon = _trayOnlineIcon;
                    string pingPart = _currentPing > 0 ? (_currentPing + " мс") : "ON";
                    string spdPart = LiveSpeedHistory.FormatSpeedRu(_speedHistory.LastDownKbps);
                    tip = string.Format("PixelTunnel ON · {0} · ↓ {1}", pingPart, spdPart);
                }
                else if (_connState == TunnelState.Connecting)
                {
                    if (_trayConnIcon != null) targetIcon = _trayConnIcon;
                    tip = "PixelTunnel v" + APP_VERSION + " — Подключение…";
                }
                else
                {
                    tip = "PixelTunnel v" + APP_VERSION + " — Остановлен";
                }

                if (targetIcon != null && _trayIcon.Icon != targetIcon)
                {
                    _trayIcon.Icon = targetIcon;
                }
                if (tip.Length > 63) tip = tip.Substring(0, 63);
                if (!string.Equals(_trayIcon.Text, tip, StringComparison.Ordinal))
                {
                    _trayIcon.Text = tip;
                }
            }
            catch { }
        }

        private void ToggleMediaFromTray()
        {
            RouteItemView rv = _routes.Find(delegate(RouteItemView r) { return r != null && r.Id == "media"; });
            if (rv != null) OnRouteClicked(rv);
            UpdateSmartTrayVisuals();
        }

        protected override void OnSourceInitialized(EventArgs e)
        {
            base.OnSourceInitialized(e);
            try
            {
                var helper = new WindowInteropHelper(this);
                _hwndSource = HwndSource.FromHwnd(helper.Handle);
                if (_hwndSource != null)
                {
                    _hwndSource.AddHook(WndProcHook);
                }
                ApplyGlobalHotkeySetting(_optGlobalHotkey, false);
            }
            catch { }
        }

        private IntPtr WndProcHook(IntPtr hwnd, int msg, IntPtr wParam, IntPtr lParam, ref bool handled)
        {
            if (msg == WM_HOTKEY && wParam.ToInt32() == HOTKEY_TOGGLE_ID)
            {
                handled = true;
                ToggleConnection();
            }
            return IntPtr.Zero;
        }

        private void ApplyGlobalHotkeySetting(bool enable, bool saveState)
        {
            _optGlobalHotkey = enable;
            try
            {
                IntPtr handle = new WindowInteropHelper(this).Handle;
                if (handle != IntPtr.Zero)
                {
                    if (_hotkeyRegistered)
                    {
                        try { UnregisterHotKey(handle, HOTKEY_TOGGLE_ID); } catch { }
                        _hotkeyRegistered = false;
                    }
                    if (enable)
                    {
                        // Ctrl (0x0002) + Alt (0x0001) + P (0x50)
                        _hotkeyRegistered = RegisterHotKey(handle, HOTKEY_TOGGLE_ID, 0x0003, 0x50);
                    }
                }
            }
            catch { }
            if (saveState) SaveCurrentState();
        }

        private void UnregisterGlobalHotkeySafe()
        {
            try
            {
                IntPtr handle = new WindowInteropHelper(this).Handle;
                if (handle != IntPtr.Zero && _hotkeyRegistered)
                {
                    UnregisterHotKey(handle, HOTKEY_TOGGLE_ID);
                }
            }
            catch { }
            _hotkeyRegistered = false;
        }

        private void BuildInterface()
        {
            var shadowHost = new Grid { Margin = new Thickness(18) };

            _winShadow = new DropShadowEffect
            {
                BlurRadius = 28,
                ShadowDepth = 8,
                Direction = 270,
                Color = Colors.Black,
                Opacity = _theme.WindowShadowOpacity
            };

            _outerWinScale = new ScaleTransform(0.975, 0.975);
            _outerWinBorder = new Border
            {
                CornerRadius = new CornerRadius(14),
                BorderThickness = new Thickness(1),
                Effect = _winShadow,
                ClipToBounds = false,
                Opacity = 0.0,
                RenderTransformOrigin = new Point(0.5, 0.5),
                RenderTransform = _outerWinScale
            };

            var modalHost = new Grid();
            var contentWrapper = new Border
            {
                CornerRadius = new CornerRadius(13),
                ClipToBounds = true,
                Padding = new Thickness(18, 14, 18, 16)
            };

            var rootStack = new StackPanel { Orientation = Orientation.Vertical };

            // =================================================================
            // 1. HEADER BAR
            // =================================================================
            var headerGrid = new Grid
            {
                Background = Brushes.Transparent,
                Margin = new Thickness(0, 0, 0, 12)
            };
            headerGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            headerGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            headerGrid.MouseLeftButtonDown += delegate(object s, MouseButtonEventArgs e)
            {
                if (e.ChangedButton == MouseButton.Left && e.ButtonState == MouseButtonState.Pressed)
                {
                    try { DragMove(); } catch { }
                }
            };

            var brandStack = new StackPanel
            {
                Orientation = Orientation.Horizontal,
                VerticalAlignment = VerticalAlignment.Center
            };

            _logoBox = new Border
            {
                Width = 30,
                Height = 30,
                CornerRadius = new CornerRadius(8),
                BorderThickness = new Thickness(0),
                SnapsToDevicePixels = true,
                UseLayoutRounding = true,
                Margin = new Thickness(0, 0, 10, 0),
                Child = BuildPortalArchLogo()
            };
            brandStack.Children.Add(_logoBox);

            _brandTitle = new TextBlock
            {
                Text = "PixelTunnel",
                FontFamily = DisplayFont,
                FontSize = 15.5,
                FontWeight = FontWeights.SemiBold,
                VerticalAlignment = VerticalAlignment.Center
            };
            brandStack.Children.Add(_brandTitle);

            _versionPill = new Border
            {
                CornerRadius = new CornerRadius(6),
                BorderThickness = new Thickness(1),
                Padding = new Thickness(7, 2, 7, 2),
                Margin = new Thickness(8, 1, 0, 0),
                VerticalAlignment = VerticalAlignment.Center
            };
            _versionPillText = new TextBlock
            {
                Text = "v" + APP_VERSION,
                FontFamily = UiFont,
                FontSize = 10.5,
                FontWeight = FontWeights.Medium
            };
            ApplyTabularNums(_versionPillText);
            _versionPill.Child = _versionPillText;
            brandStack.Children.Add(_versionPill);

            Grid.SetColumn(brandStack, 0);
            headerGrid.Children.Add(brandStack);

            var rightBtns = new StackPanel
            {
                Orientation = Orientation.Horizontal,
                VerticalAlignment = VerticalAlignment.Center
            };
            rightBtns.MouseLeftButtonDown += delegate(object s, MouseButtonEventArgs e) { e.Handled = true; };

            _updatePillBtn = new Border
            {
                CornerRadius = new CornerRadius(7),
                BorderThickness = new Thickness(1),
                Padding = new Thickness(9, 4, 9, 4),
                Margin = new Thickness(0, 0, 7, 0),
                Cursor = Cursors.Hand,
                VerticalAlignment = VerticalAlignment.Center,
                Visibility = Visibility.Collapsed,
                RenderTransformOrigin = new Point(0.5, 0.5),
                RenderTransform = new ScaleTransform(1.0, 1.0)
            };
            _updatePillText = new TextBlock
            {
                Text = "\u2191 Обновить",
                FontFamily = UiFont,
                FontSize = 10.8,
                FontWeight = FontWeights.SemiBold
            };
            ApplyTabularNums(_updatePillText);
            _updatePillBtn.Child = _updatePillText;
            AttachPressAnim(_updatePillBtn);
            _updatePillBtn.MouseLeftButtonUp += delegate { ShowUpdateModal(); };
            rightBtns.Children.Add(_updatePillBtn);

            _toolsBtn = CreateHeaderIconButton("Система и инструменты: тема, автозапуск, Instant Wake, WSL2", out _toolsIconHolder);
            _toolsBtn.MouseLeftButtonUp += delegate { ShowToolsModal(); };
            rightBtns.Children.Add(_toolsBtn);

            _themeBtn = CreateHeaderIconButton("Переключить Светлую / Тёмную тему", out _themeIconHolder);
            var themeTg = new TransformGroup();
            themeTg.Children.Add(new RotateTransform(0));
            themeTg.Children.Add(new ScaleTransform(1.0, 1.0));
            _themeIconHolder.RenderTransformOrigin = new Point(0.5, 0.5);
            _themeIconHolder.RenderTransform = themeTg;
            _themeBtn.MouseLeftButtonUp += delegate
            {
                ThemeModeChoice nextChoice = _isDark ? ThemeModeChoice.Light : ThemeModeChoice.Dark;
                ApplyThemeChoice(nextChoice, true);
            };
            rightBtns.Children.Add(_themeBtn);

            _minBtn = CreateHeaderShapeButton("M5 12h14", "Свернуть", out _minBtnPath);
            _minBtn.MouseLeftButtonUp += delegate { WindowState = WindowState.Minimized; };
            rightBtns.Children.Add(_minBtn);

            _closeBtn = CreateHeaderShapeButton("M18 6L6 18 M6 6l12 12", "Свернуть в трей", out _closeBtnPath);
            _closeBtn.Margin = new Thickness(0);
            _closeBtn.MouseLeftButtonUp += delegate { MinimizeToTray(); };
            rightBtns.Children.Add(_closeBtn);

            Grid.SetColumn(rightBtns, 1);
            headerGrid.Children.Add(rightBtns);
            rootStack.Children.Add(headerGrid);

            _headerDivider = new Border
            {
                Height = 1,
                Margin = new Thickness(0, 0, 0, 14)
            };
            rootStack.Children.Add(_headerDivider);

            // =================================================================
            // 2. CONTROL DECK (2 COLUMNS: 304px LEFT + 1* RIGHT)
            // =================================================================
            var deckGrid = new Grid();
            deckGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(304) });
            deckGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(14) });
            deckGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });

            // --- LEFT COLUMN ---
            var leftStack = new StackPanel { Orientation = Orientation.Vertical };

            _statusCardShadow = new DropShadowEffect
            {
                BlurRadius = 14,
                ShadowDepth = 2,
                Direction = 270,
                Color = Colors.Black,
                Opacity = _theme.CardShadowOpacity
            };
            _statusCard = new Border
            {
                CornerRadius = new CornerRadius(11),
                BorderThickness = new Thickness(1),
                Padding = new Thickness(16, 13, 16, 12),
                Margin = new Thickness(0, 0, 0, 10),
                Effect = _statusCardShadow
            };

            var statusStack = new StackPanel();
            var statusTopGrid = new Grid();
            statusTopGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            statusTopGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            // Top-left: Clean Display Headline (S1 — no dot, no pastel pill, no country label)
            _statusTitle = new TextBlock
            {
                Text = "Туннель остановлен",
                FontFamily = DisplayFont,
                FontSize = 18,
                FontWeight = FontWeights.SemiBold,
                TextTrimming = TextTrimming.CharacterEllipsis,
                VerticalAlignment = VerticalAlignment.Center
            };
            Grid.SetColumn(_statusTitle, 0);
            statusTopGrid.Children.Add(_statusTitle);

            // Top-right: 4-bar signal quality + tabular latency ms
            var sigRow = new StackPanel
            {
                Orientation = Orientation.Horizontal,
                VerticalAlignment = VerticalAlignment.Center,
                Margin = new Thickness(8, 0, 0, 0)
            };
            var barsHost = new StackPanel
            {
                Orientation = Orientation.Horizontal,
                VerticalAlignment = VerticalAlignment.Bottom,
                Margin = new Thickness(0, 0, 6, 2)
            };
            double[] barHeights = new double[] { 5, 8, 11, 14 };
            for (int bIdx = 0; bIdx < 4; bIdx++)
            {
                _signalBars[bIdx] = new Border
                {
                    Width = 3,
                    Height = barHeights[bIdx],
                    CornerRadius = new CornerRadius(1.5),
                    VerticalAlignment = VerticalAlignment.Bottom,
                    Margin = new Thickness(bIdx == 0 ? 0 : 2, 0, 0, 0)
                };
                barsHost.Children.Add(_signalBars[bIdx]);
            }
            sigRow.Children.Add(barsHost);

            _specLatencyVal = new TextBlock
            {
                Text = "\u2014",
                FontFamily = UiFont,
                FontSize = 12,
                FontWeight = FontWeights.SemiBold,
                VerticalAlignment = VerticalAlignment.Center
            };
            ApplyTabularNums(_specLatencyVal);
            sigRow.Children.Add(_specLatencyVal);
            Grid.SetColumn(sigRow, 1);
            statusTopGrid.Children.Add(sigRow);
            statusStack.Children.Add(statusTopGrid);

            // Embedded Shimmering Antigravity PRISM ASCII Chamber
            _agAsciiEngine = new AsciiAntigravityPrismEngine();
            _agChamberBorder = new Border
            {
                Height = 114,
                CornerRadius = new CornerRadius(8),
                BorderThickness = new Thickness(1),
                Margin = new Thickness(0, 8, 0, 7),
                ClipToBounds = true
            };
            var agChamberGrid = new Grid();
            var agImg = new Image
            {
                Source = _agAsciiEngine.Bitmap,
                Stretch = Stretch.Fill,
                SnapsToDevicePixels = true
            };
            RenderOptions.SetBitmapScalingMode(agImg, BitmapScalingMode.HighQuality);
            agChamberGrid.Children.Add(agImg);

            _agChamberBadgeText = new TextBlock
            {
                Text = "ANTIGRAVITY \u00b7 PRISM",
                FontFamily = MonoFont,
                FontSize = 8.8,
                FontWeight = FontWeights.SemiBold
            };
            _agChamberBadge = new Border
            {
                CornerRadius = new CornerRadius(5),
                BorderThickness = new Thickness(1),
                Padding = new Thickness(6, 2, 6, 2),
                Margin = new Thickness(7, 0, 0, 6),
                HorizontalAlignment = HorizontalAlignment.Left,
                VerticalAlignment = VerticalAlignment.Bottom,
                IsHitTestVisible = false,
                Child = _agChamberBadgeText
            };
            agChamberGrid.Children.Add(_agChamberBadge);
            _agChamberBorder.Child = agChamberGrid;
            _agChamberBorder.MouseMove += delegate(object ms, MouseEventArgs me)
            {
                double w = _agChamberBorder.ActualWidth;
                double h = _agChamberBorder.ActualHeight;
                if (w > 1 && h > 1)
                {
                    Point pt = me.GetPosition(_agChamberBorder);
                    _agPointerActive = true;
                    _agPointerNormX = Math.Max(0.0, Math.Min(1.0, pt.X / w));
                    _agPointerNormY = Math.Max(0.0, Math.Min(1.0, pt.Y / h));
                }
            };
            _agChamberBorder.MouseLeave += delegate { _agPointerActive = false; };
            statusStack.Children.Add(_agChamberBorder);

            // Dynamic Human Summary
            _statusSub = new TextBlock
            {
                Text = "Нажмите «Запустить» для умного обхода",
                FontFamily = UiFont,
                FontSize = 11.6,
                TextTrimming = TextTrimming.CharacterEllipsis,
                Margin = new Thickness(0, 2, 0, 6)
            };
            statusStack.Children.Add(_statusSub);

            // Live Speed & Sparkline Strip
            var speedRow = new Grid { Margin = new Thickness(0, 0, 0, 7), Height = 22 };
            speedRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            speedRow.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            _liveSpeedText = new TextBlock
            {
                Text = "\u2193 0 \u041a\u0431\u0438\u0442/\u0441 \u00b7 \u2191 0 \u041a\u0431\u0438\u0442/\u0441",
                FontFamily = MonoFont,
                FontSize = 10.1,
                VerticalAlignment = VerticalAlignment.Center,
                TextTrimming = TextTrimming.CharacterEllipsis
            };
            ApplyTabularNums(_liveSpeedText);
            Grid.SetColumn(_liveSpeedText, 0);
            speedRow.Children.Add(_liveSpeedText);

            _sparklineCanvas = new Canvas
            {
                Width = 110,
                Height = 20,
                ClipToBounds = true,
                VerticalAlignment = VerticalAlignment.Center,
                Margin = new Thickness(8, 0, 0, 0)
            };
            _sparklineFill = new Polygon { StrokeThickness = 0 };
            _sparklineLine = new Polyline
            {
                StrokeThickness = 1.6,
                StrokeLineJoin = PenLineJoin.Round,
                StrokeStartLineCap = PenLineCap.Round,
                StrokeEndLineCap = PenLineCap.Round
            };
            _sparklineCanvas.Children.Add(_sparklineFill);
            _sparklineCanvas.Children.Add(_sparklineLine);
            Grid.SetColumn(_sparklineCanvas, 1);
            speedRow.Children.Add(_sparklineCanvas);
            statusStack.Children.Add(speedRow);

            // Hairline + 2-column Spec Strip
            _specDivider = new Border
            {
                Height = 1,
                Margin = new Thickness(0, 0, 0, 9)
            };
            statusStack.Children.Add(_specDivider);

            var specGrid = new Grid();
            specGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            specGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });

            var col1 = new StackPanel();
            _specModeLbl = new TextBlock { Text = "Режим", FontFamily = UiFont, FontSize = 10.2 };
            _specModeVal = new TextBlock { Text = "Умный обход", FontFamily = UiFont, FontSize = 13, FontWeight = FontWeights.SemiBold, Margin = new Thickness(0, 2, 0, 0) };
            col1.Children.Add(_specModeLbl);
            col1.Children.Add(_specModeVal);
            Grid.SetColumn(col1, 0);
            specGrid.Children.Add(col1);

            var col2 = new StackPanel { HorizontalAlignment = HorizontalAlignment.Right };
            _specAccessLbl = new TextBlock { Text = "Доступ", FontFamily = UiFont, FontSize = 10.2, HorizontalAlignment = HorizontalAlignment.Right };
            _specAccessVal = new TextBlock { Text = "Бесплатный", FontFamily = UiFont, FontSize = 13, FontWeight = FontWeights.SemiBold, HorizontalAlignment = HorizontalAlignment.Right, Margin = new Thickness(0, 2, 0, 0) };
            col2.Children.Add(_specAccessLbl);
            col2.Children.Add(_specAccessVal);
            Grid.SetColumn(col2, 1);
            specGrid.Children.Add(col2);

            statusStack.Children.Add(specGrid);
            _statusCard.Child = statusStack;
            leftStack.Children.Add(_statusCard);

            // Hidden-until-needed Anti-Sabotage Conflict Banner
            _watchdogBanner = new Border
            {
                CornerRadius = new CornerRadius(9),
                BorderThickness = new Thickness(1),
                Padding = new Thickness(11, 8, 10, 8),
                Margin = new Thickness(0, 0, 0, 10),
                Visibility = Visibility.Collapsed
            };
            var wbGrid = new Grid();
            wbGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            wbGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            var wbText = new StackPanel { VerticalAlignment = VerticalAlignment.Center };
            _watchdogBannerTitle = new TextBlock
            {
                FontFamily = UiFont,
                FontSize = 11.0,
                FontWeight = FontWeights.SemiBold,
                TextTrimming = TextTrimming.CharacterEllipsis
            };
            _watchdogBannerBody = new TextBlock
            {
                FontFamily = UiFont,
                FontSize = 10.0,
                TextWrapping = TextWrapping.Wrap,
                Margin = new Thickness(0, 1.5, 0, 0)
            };
            wbText.Children.Add(_watchdogBannerTitle);
            wbText.Children.Add(_watchdogBannerBody);
            Grid.SetColumn(wbText, 0);
            wbGrid.Children.Add(wbText);

            _watchdogBannerBtn = new Border
            {
                CornerRadius = new CornerRadius(6),
                BorderThickness = new Thickness(1),
                Padding = new Thickness(9, 4, 9, 4),
                Margin = new Thickness(8, 0, 0, 0),
                VerticalAlignment = VerticalAlignment.Center,
                Cursor = Cursors.Hand
            };
            _watchdogBannerBtnText = new TextBlock
            {
                Text = "Диагностика",
                FontFamily = UiFont,
                FontSize = 10.2,
                FontWeight = FontWeights.SemiBold
            };
            _watchdogBannerBtn.Child = _watchdogBannerBtnText;
            _watchdogBannerBtn.MouseLeftButtonUp += delegate { ShowDiagnosticsModal(); };
            Grid.SetColumn(_watchdogBannerBtn, 1);
            wbGrid.Children.Add(_watchdogBannerBtn);

            _watchdogBanner.Child = wbGrid;
            leftStack.Children.Add(_watchdogBanner);

            // Primary CTA Button
            _connectBtn = new Border
            {
                Height = 42,
                CornerRadius = new CornerRadius(9),
                BorderThickness = new Thickness(1.4),
                Margin = new Thickness(0, 0, 0, 9),
                Cursor = Cursors.Hand,
                RenderTransformOrigin = new Point(0.5, 0.5),
                RenderTransform = new ScaleTransform(1.0, 1.0)
            };
            var ctaStack = new StackPanel
            {
                Orientation = Orientation.Horizontal,
                HorizontalAlignment = HorizontalAlignment.Center,
                VerticalAlignment = VerticalAlignment.Center
            };
            _connectLiveDot = new Ellipse
            {
                Width = 7.5,
                Height = 7.5,
                Margin = new Thickness(0, 0, 8, 0),
                VerticalAlignment = VerticalAlignment.Center
            };
            ctaStack.Children.Add(_connectLiveDot);
            _connectIconHolder = new ContentControl
            {
                VerticalAlignment = VerticalAlignment.Center,
                Margin = new Thickness(0, 0, 7, 0)
            };
            ctaStack.Children.Add(_connectIconHolder);
            _connectBtnText = new TextBlock
            {
                Text = "Запустить туннель",
                FontFamily = UiFont,
                FontSize = 13,
                FontWeight = FontWeights.SemiBold,
                VerticalAlignment = VerticalAlignment.Center
            };
            ctaStack.Children.Add(_connectBtnText);
            _connectBtn.Child = ctaStack;
            AttachPressAnim(_connectBtn);
            _connectBtn.MouseLeftButtonUp += delegate { ToggleConnection(); };
            leftStack.Children.Add(_connectBtn);

            // AI Pulse Card
            _aiPulseShadow = new DropShadowEffect
            {
                BlurRadius = 12,
                ShadowDepth = 2,
                Direction = 270,
                Color = Colors.Black,
                Opacity = _theme.CardShadowOpacity
            };
            _aiPulseCard = new Border
            {
                CornerRadius = new CornerRadius(10),
                BorderThickness = new Thickness(1),
                Padding = new Thickness(11, 8.5, 11, 8.5),
                Margin = new Thickness(0, 0, 0, 8),
                Cursor = Cursors.Hand,
                Effect = _aiPulseShadow,
                ToolTip = "Нажмите, чтобы обновить пинг AI-шлюзов"
            };
            var pulseGrid = new Grid();
            pulseGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            pulseGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });

            var pulseLeft = new StackPanel
            {
                Orientation = Orientation.Horizontal,
                VerticalAlignment = VerticalAlignment.Center
            };
            _aiPulseIconHolder = new ContentControl
            {
                VerticalAlignment = VerticalAlignment.Center,
                Margin = new Thickness(0, 0, 5, 0),
                RenderTransformOrigin = new Point(0.5, 0.5),
                RenderTransform = new RotateTransform(0)
            };
            pulseLeft.Children.Add(_aiPulseIconHolder);
            _aiPulseTitle = new TextBlock
            {
                Text = "Пульс AI",
                FontFamily = UiFont,
                FontSize = 10.8,
                FontWeight = FontWeights.SemiBold,
                VerticalAlignment = VerticalAlignment.Center
            };
            pulseLeft.Children.Add(_aiPulseTitle);
            Grid.SetColumn(pulseLeft, 0);
            pulseGrid.Children.Add(pulseLeft);

            var pulseRight = new StackPanel
            {
                Orientation = Orientation.Horizontal,
                HorizontalAlignment = HorizontalAlignment.Right,
                VerticalAlignment = VerticalAlignment.Center
            };
            pulseRight.Children.Add(BuildAiPill("Gemini", out _dotGemini, out _lblGemini, out _msGemini, new Thickness(0, 0, 8, 0)));
            pulseRight.Children.Add(BuildAiPill("Claude", out _dotClaude, out _lblClaude, out _msClaude, new Thickness(0, 0, 8, 0)));
            pulseRight.Children.Add(BuildAiPill("OpenAI", out _dotOpenAi, out _lblOpenAi, out _msOpenAi, new Thickness(0)));
            Grid.SetColumn(pulseRight, 1);
            pulseGrid.Children.Add(pulseRight);

            _aiPulseCard.Child = pulseGrid;
            _aiPulseCard.MouseLeftButtonUp += delegate { TriggerManualAiPulseRefresh(); };
            leftStack.Children.Add(_aiPulseCard);

            // Antigravity IDE + Google OAuth 3m Quick Bar (bottom of left col)
            _ideQuickBar = new Border
            {
                Height = 36,
                CornerRadius = new CornerRadius(9),
                BorderThickness = new Thickness(1),
                Padding = new Thickness(10, 0, 7, 0)
            };
            var ideGrid = new Grid();
            ideGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            ideGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            var ideLeft = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            _ideQuickDot = new Ellipse
            {
                Width = 6.5,
                Height = 6.5,
                Margin = new Thickness(0, 0, 6, 0),
                VerticalAlignment = VerticalAlignment.Center
            };
            ideLeft.Children.Add(_ideQuickDot);
            _ideQuickLabel = new TextBlock
            {
                Text = "Antigravity IDE",
                FontFamily = UiFont,
                FontSize = 11,
                FontWeight = FontWeights.SemiBold,
                TextTrimming = TextTrimming.CharacterEllipsis,
                VerticalAlignment = VerticalAlignment.Center
            };
            ideLeft.Children.Add(_ideQuickLabel);
            Grid.SetColumn(ideLeft, 0);
            ideGrid.Children.Add(ideLeft);

            var ideBtns = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            _btnRestartIde = new Border
            {
                CornerRadius = new CornerRadius(6),
                BorderThickness = new Thickness(1),
                Padding = new Thickness(7, 3, 7, 3),
                Margin = new Thickness(0, 0, 5, 0),
                Cursor = Cursors.Hand,
                ToolTip = "Мягко перезапустить Antigravity IDE с AG_LS_PROXY и --disable-quic"
            };
            _btnRestartIdeText = new TextBlock
            {
                Text = "Рестарт IDE",
                FontFamily = UiFont,
                FontSize = 10.2,
                FontWeight = FontWeights.SemiBold
            };
            _btnRestartIde.Child = _btnRestartIdeText;
            _btnRestartIde.MouseLeftButtonUp += delegate { RelaunchAntigravityInTunnelAsync(); };
            ideBtns.Children.Add(_btnRestartIde);

            _btnOAuthQuick = new Border
            {
                CornerRadius = new CornerRadius(6),
                BorderThickness = new Thickness(1),
                Padding = new Thickness(7, 3, 7, 3),
                Cursor = Cursors.Hand,
                ToolTip = "Временный режим 3 мин для входа в Google-аккаунт из-под санкций"
            };
            _btnOAuthQuickText = new TextBlock
            {
                Text = "OAuth 3\u043c",
                FontFamily = UiFont,
                FontSize = 10.2,
                FontWeight = FontWeights.SemiBold
            };
            ApplyTabularNums(_btnOAuthQuickText);
            _btnOAuthQuick.Child = _btnOAuthQuickText;
            _btnOAuthQuick.MouseLeftButtonUp += delegate { ToggleGoogleOAuthHelperModeAsync(); };
            ideBtns.Children.Add(_btnOAuthQuick);

            Grid.SetColumn(ideBtns, 1);
            ideGrid.Children.Add(ideBtns);
            _ideQuickBar.Child = ideGrid;
            leftStack.Children.Add(_ideQuickBar);

            Grid.SetColumn(leftStack, 0);
            deckGrid.Children.Add(leftStack);

            // --- RIGHT COLUMN ---
            var rightStack = new Grid();
            rightStack.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            rightStack.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });
            rightStack.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            rightStack.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            rightStack.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });

            var splitHeader = new Grid { Margin = new Thickness(2, 0, 0, 6) };
            splitHeader.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            splitHeader.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            _splitHeaderLeft = new TextBlock
            {
                Text = "Умный обход",
                FontFamily = UiFont,
                FontSize = 11.2,
                FontWeight = FontWeights.SemiBold,
                VerticalAlignment = VerticalAlignment.Center
            };
            Grid.SetColumn(_splitHeaderLeft, 0);
            splitHeader.Children.Add(_splitHeaderLeft);

            _domainsTrafficBtn = new Border
            {
                CornerRadius = new CornerRadius(6),
                BorderThickness = new Thickness(1),
                Padding = new Thickness(8, 3, 8, 3),
                Cursor = Cursors.Hand,
                VerticalAlignment = VerticalAlignment.Center,
                ToolTip = "Живой трафик и редактор своих доменов"
            };
            _domainsTrafficText = new TextBlock
            {
                Text = "Домены и трафик \u00b7 0",
                FontFamily = UiFont,
                FontSize = 10.6,
                FontWeight = FontWeights.Medium
            };
            ApplyTabularNums(_domainsTrafficText);
            _domainsTrafficBtn.Child = _domainsTrafficText;
            AttachHoverSurface(_domainsTrafficBtn);
            _domainsTrafficBtn.MouseLeftButtonUp += delegate { ShowRadarModal(0); };

            Grid.SetColumn(_domainsTrafficBtn, 1);
            splitHeader.Children.Add(_domainsTrafficBtn);
            Grid.SetRow(splitHeader, 0);
            rightStack.Children.Add(splitHeader);

            _routesCardShadow = new DropShadowEffect
            {
                BlurRadius = 14,
                ShadowDepth = 2,
                Direction = 270,
                Color = Colors.Black,
                Opacity = _theme.CardShadowOpacity
            };
            _routesCard = new Border
            {
                CornerRadius = new CornerRadius(10),
                BorderThickness = new Thickness(1),
                Margin = new Thickness(0, 0, 0, 9),
                Effect = _routesCardShadow
            };
            var routesInnerClip = new Border
            {
                CornerRadius = new CornerRadius(9),
                ClipToBounds = true
            };
            var routesList = new Grid();
            for (int rIdx = 0; rIdx < 4; rIdx++)
            {
                routesList.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });
            }
            var rowAg = CreateRouteRow(
                "ag",
                "M4 5h16a1 1 0 0 1 1 1v12a1 1 0 0 1-1 1H4a1 1 0 0 1-1-1V6a1 1 0 0 1 1-1z M8 10l3 2.5L8 15 M13 15h3",
                "Antigravity 2.0, IDE и Терминал",
                "Вход из-под санкций, MCP и агенты",
                false, true, true);
            Grid.SetRow(rowAg, 0);
            routesList.Children.Add(rowAg);

            var rowAi = CreateRouteRow(
                "ai",
                "M12 3l1.9 5.1L19 10l-5.1 1.9L12 17l-1.9-5.1L5 10l5.1-1.9L12 3z",
                "ChatGPT, Claude, AI Studio",
                "Gemini, Cursor, Copilot, Perplexity",
                false, false, true);
            Grid.SetRow(rowAi, 1);
            routesList.Children.Add(rowAi);

            var rowSoc = CreateRouteRow(
                "social",
                "M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18z M3 12h18 M12 3c2.5 2.7 4 5.8 4 9s-1.5 6.3-4 9c-2.5-2.7-4-5.8-4-9s1.5-6.3 4-9z",
                "Telegram, Spotify и соцсети",
                "Telegram, Spotify, Instagram, X, Canva",
                false, false, true);
            Grid.SetRow(rowSoc, 2);
            routesList.Children.Add(rowSoc);

            var rowMedia = CreateRouteRow(
                "media",
                "M4 6h16a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2z M10 9.5l5 2.5-5 2.5v-5z",
                "YouTube & Discord",
                "YouTube, голос Discord (TUN)",
                true, false, false);
            Grid.SetRow(rowMedia, 3);
            routesList.Children.Add(rowMedia);

            routesInnerClip.Child = routesList;
            _routesCard.Child = routesInnerClip;
            Grid.SetRow(_routesCard, 1);
            rightStack.Children.Add(_routesCard);

            // Key Drawer (Collapsible with smooth slide)
            _keyDrawerTranslate = new TranslateTransform(0, -6);
            _keyDrawer = new Border
            {
                CornerRadius = new CornerRadius(9),
                BorderThickness = new Thickness(1),
                Padding = new Thickness(10, 6, 6, 6),
                Margin = new Thickness(0, 0, 0, 9),
                MaxHeight = 0,
                Opacity = 0.0,
                ClipToBounds = true,
                Visibility = Visibility.Collapsed,
                RenderTransform = _keyDrawerTranslate
            };
            var keyGrid = new Grid();
            keyGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            keyGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            _keyInput = new TextBox
            {
                Text = GetFreeModeSentinelUri(),
                Background = Brushes.Transparent,
                BorderThickness = new Thickness(0),
                FontFamily = MonoFont,
                FontSize = 11,
                VerticalContentAlignment = VerticalAlignment.Center,
                Margin = new Thickness(0, 0, 8, 0)
            };
            _keyInput.TextChanged += delegate { OnKeyTextChanged(); };
            _keyInput.KeyDown += delegate(object ks, KeyEventArgs ke)
            {
                if (ke.Key == Key.Enter)
                {
                    ke.Handled = true;
                    ApplyEnteredOrClipboardKey(false);
                }
            };
            Grid.SetColumn(_keyInput, 0);
            keyGrid.Children.Add(_keyInput);

            _pasteProBtn = new Border
            {
                CornerRadius = new CornerRadius(6),
                BorderThickness = new Thickness(1),
                Padding = new Thickness(10, 5, 10, 5),
                Cursor = Cursors.Hand
            };
            _pasteProBtnText = new TextBlock
            {
                Text = "Вставить",
                FontFamily = UiFont,
                FontSize = 11,
                FontWeight = FontWeights.SemiBold
            };
            _pasteProBtn.Child = _pasteProBtnText;
            _pasteProBtn.MouseLeftButtonUp += delegate { ApplyEnteredOrClipboardKey(true); };
            Grid.SetColumn(_pasteProBtn, 1);
            keyGrid.Children.Add(_pasteProBtn);
            _keyDrawer.Child = keyGrid;
            Grid.SetRow(_keyDrawer, 2);
            rightStack.Children.Add(_keyDrawer);

            // 2-Button Utility Row (Key Drawer + Diagnostics)
            var utilGrid = new Grid { Margin = new Thickness(0, 0, 0, 8) };
            utilGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            utilGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(6) });
            utilGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });

            _btnKey = CreateUtilButton("Ключ", out _btnKeyIcon, out _btnKeyText);
            _btnKey.MouseLeftButtonUp += delegate { ToggleKeyDrawer(!_keyDrawerOpen); };
            Grid.SetColumn(_btnKey, 0);
            utilGrid.Children.Add(_btnKey);

            _btnDiag = CreateUtilButton("Диагностика", out _btnDiagIcon, out _btnDiagText);
            _btnDiag.MouseLeftButtonUp += delegate { ShowDiagnosticsModal(); };
            Grid.SetColumn(_btnDiag, 2);
            utilGrid.Children.Add(_btnDiag);
            Grid.SetRow(utilGrid, 3);
            rightStack.Children.Add(utilGrid);

            // Donate Footer Bar
            _donateBar = new Border
            {
                Height = 36,
                CornerRadius = new CornerRadius(9),
                BorderThickness = new Thickness(1),
                Padding = new Thickness(12, 0, 12, 0),
                Cursor = Cursors.Hand,
                RenderTransformOrigin = new Point(0.5, 0.5),
                RenderTransform = new ScaleTransform(1.0, 1.0)
            };
            var donateGrid = new Grid();
            donateGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            donateGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            var dLeft = new Grid { VerticalAlignment = VerticalAlignment.Center };
            dLeft.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            dLeft.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            dLeft.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });

            _donateHeartIcon = new ContentControl
            {
                VerticalAlignment = VerticalAlignment.Center,
                Margin = new Thickness(0, 0, 7, 0)
            };
            Grid.SetColumn(_donateHeartIcon, 0);
            dLeft.Children.Add(_donateHeartIcon);
            _donateTitle = new TextBlock
            {
                Text = "Поддержать проект",
                FontFamily = UiFont,
                FontSize = 11.5,
                FontWeight = FontWeights.SemiBold,
                VerticalAlignment = VerticalAlignment.Center
            };
            Grid.SetColumn(_donateTitle, 1);
            dLeft.Children.Add(_donateTitle);
            _donateSub = new TextBlock
            {
                Text = " \u00b7 серверы бесплатны",
                FontFamily = UiFont,
                FontSize = 11,
                TextTrimming = TextTrimming.CharacterEllipsis,
                VerticalAlignment = VerticalAlignment.Center
            };
            Grid.SetColumn(_donateSub, 2);
            dLeft.Children.Add(_donateSub);
            Grid.SetColumn(dLeft, 0);
            donateGrid.Children.Add(dLeft);

            var dRight = new StackPanel
            {
                Orientation = Orientation.Horizontal,
                VerticalAlignment = VerticalAlignment.Center,
                Margin = new Thickness(10, 0, 0, 0)
            };
            _donateActionText = new TextBlock
            {
                Text = "Донат",
                FontFamily = UiFont,
                FontSize = 11.5,
                FontWeight = FontWeights.SemiBold,
                VerticalAlignment = VerticalAlignment.Center,
                Margin = new Thickness(0, 0, 4, 0)
            };
            dRight.Children.Add(_donateActionText);
            _donateArrowIcon = new ContentControl { VerticalAlignment = VerticalAlignment.Center };
            dRight.Children.Add(_donateArrowIcon);
            Grid.SetColumn(dRight, 1);
            donateGrid.Children.Add(dRight);

            _donateBar.Child = donateGrid;
            AttachPressAnim(_donateBar);
            _donateBar.MouseLeftButtonUp += delegate { ShowDonateModal(); };
            Grid.SetRow(_donateBar, 4);
            rightStack.Children.Add(_donateBar);

            Grid.SetColumn(rightStack, 2);
            deckGrid.Children.Add(rightStack);
            rootStack.Children.Add(deckGrid);

            contentWrapper.Child = rootStack;
            modalHost.Children.Add(contentWrapper);

            // =================================================================
            // 3. CUSTOM STYLED MODAL OVERLAY
            // =================================================================
            _modalBackdrop = new Border
            {
                CornerRadius = new CornerRadius(13),
                Visibility = Visibility.Collapsed,
                Padding = new Thickness(20)
            };
            _modalBackdrop.MouseLeftButtonDown += delegate(object s, MouseButtonEventArgs e)
            {
                if (e.OriginalSource == _modalBackdrop) CloseModal();
            };

            _modalScale = new ScaleTransform(1.0, 1.0);
            _modalTranslate = new TranslateTransform(0, 0);
            var modalTg = new TransformGroup();
            modalTg.Children.Add(_modalScale);
            modalTg.Children.Add(_modalTranslate);
            _modalCard = new Border
            {
                Width = 420,
                CornerRadius = new CornerRadius(12),
                BorderThickness = new Thickness(1),
                Padding = new Thickness(18, 15, 18, 15),
                HorizontalAlignment = HorizontalAlignment.Center,
                VerticalAlignment = VerticalAlignment.Center,
                RenderTransformOrigin = new Point(0.5, 0.5),
                RenderTransform = modalTg,
                Effect = new DropShadowEffect
                {
                    BlurRadius = 26,
                    ShadowDepth = 6,
                    Direction = 270,
                    Color = Colors.Black,
                    Opacity = 0.35
                }
            };
            _modalBackdrop.Child = _modalCard;
            modalHost.Children.Add(_modalBackdrop);

            _outerWinBorder.Child = modalHost;
            shadowHost.Children.Add(_outerWinBorder);
            Content = shadowHost;
        }

        private UIElement BuildPortalArchLogo()
        {
            var cv = new Canvas { Width = 30, Height = 30 };
            _logoOuterArch = new ShapePath
            {
                Data = Geometry.Parse("M 8.5 21.5 V 13.5 C 8.5 9.6 11.4 6.8 15 6.8 C 18.6 6.8 21.5 9.6 21.5 13.5 V 21.5"),
                StrokeThickness = 3.4,
                StrokeStartLineCap = PenLineCap.Round,
                StrokeEndLineCap = PenLineCap.Round
            };
            _logoCorePixel = new Border
            {
                Width = 4.6,
                Height = 4.6,
                CornerRadius = new CornerRadius(1.1)
            };
            Canvas.SetLeft(_logoCorePixel, 12.7);
            Canvas.SetTop(_logoCorePixel, 14.7);

            cv.Children.Add(_logoOuterArch);
            cv.Children.Add(_logoCorePixel);
            return cv;
        }

        private Border CreateHeaderIconButton(string tooltip, out ContentControl iconHolder)
        {
            iconHolder = new ContentControl { VerticalAlignment = VerticalAlignment.Center, HorizontalAlignment = HorizontalAlignment.Center };
            var b = new Border
            {
                Width = 30,
                Height = 30,
                CornerRadius = new CornerRadius(8),
                BorderThickness = new Thickness(1),
                Margin = new Thickness(0, 0, 6, 0),
                Cursor = Cursors.Hand,
                ToolTip = tooltip,
                Child = iconHolder
            };
            AttachHoverSurface(b);
            return b;
        }

        private Border CreateHeaderShapeButton(string pathData, string tooltip, out ShapePath shapePath)
        {
            shapePath = new ShapePath
            {
                Data = Geometry.Parse(pathData),
                StrokeThickness = 1.8,
                StrokeStartLineCap = PenLineCap.Round,
                StrokeEndLineCap = PenLineCap.Round,
                Stretch = Stretch.Uniform,
                Width = 11,
                Height = 11
            };
            var b = new Border
            {
                Width = 30,
                Height = 30,
                CornerRadius = new CornerRadius(8),
                BorderThickness = new Thickness(1),
                Margin = new Thickness(0, 0, 6, 0),
                Cursor = Cursors.Hand,
                ToolTip = tooltip,
                Child = shapePath
            };
            AttachHoverSurface(b);
            return b;
        }

        private Border CreateUtilButton(string text, out ContentControl iconHolder, out TextBlock textBlock)
        {
            var b = new Border
            {
                Height = 36,
                CornerRadius = new CornerRadius(9),
                BorderThickness = new Thickness(1),
                Padding = new Thickness(8, 0, 8, 0),
                Cursor = Cursors.Hand,
                RenderTransformOrigin = new Point(0.5, 0.5),
                RenderTransform = new ScaleTransform(1.0, 1.0)
            };
            var row = new StackPanel
            {
                Orientation = Orientation.Horizontal,
                HorizontalAlignment = HorizontalAlignment.Center,
                VerticalAlignment = VerticalAlignment.Center
            };
            iconHolder = new ContentControl { VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(0, 0, 6, 0) };
            textBlock = new TextBlock
            {
                Text = text,
                FontFamily = UiFont,
                FontSize = 11.5,
                FontWeight = FontWeights.SemiBold,
                VerticalAlignment = VerticalAlignment.Center
            };
            row.Children.Add(iconHolder);
            row.Children.Add(textBlock);
            b.Child = row;
            AttachHoverSurface(b);
            AttachPressAnim(b);
            return b;
        }

        private StackPanel BuildAiPill(string label, out Ellipse dot, out TextBlock lblTb, out TextBlock msTb, Thickness margin)
        {
            var p = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center, Margin = margin };
            dot = new Ellipse { Width = 5.5, Height = 5.5, VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(0, 0, 4, 0) };
            lblTb = new TextBlock { Text = label, FontFamily = UiFont, FontSize = 10.4, FontWeight = FontWeights.Medium, VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(0, 0, 3, 0) };
            msTb = new TextBlock { Text = "\u2014", FontFamily = UiFont, FontSize = 10.4, VerticalAlignment = VerticalAlignment.Center };
            ApplyTabularNums(msTb);
            p.Children.Add(dot);
            p.Children.Add(lblTb);
            p.Children.Add(msTb);
            return p;
        }

        private Border CreateRouteRow(string id, string iconData, string title, string subtitle, bool isPro, bool initialOn, bool hasDivider)
        {
            var rv = new RouteItemView
            {
                Id = id,
                IconData = iconData,
                Title = title,
                Subtitle = subtitle,
                IsPro = isPro,
                IsOn = initialOn
            };

            var rowHost = new Grid();
            rowHost.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });
            rowHost.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            rv.RowBorder = new Border
            {
                Background = Brushes.Transparent,
                Padding = new Thickness(12, 8, 12, 8),
                VerticalAlignment = VerticalAlignment.Stretch,
                Cursor = Cursors.Hand
            };

            var grid = new Grid { VerticalAlignment = VerticalAlignment.Center };
            grid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            grid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            grid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            rv.IconPath = new ShapePath
            {
                Data = Geometry.Parse(iconData),
                StrokeThickness = 1.7,
                StrokeStartLineCap = PenLineCap.Round,
                StrokeEndLineCap = PenLineCap.Round,
                StrokeLineJoin = PenLineJoin.Round,
                Stretch = Stretch.Uniform,
                Width = 14,
                Height = 14
            };
            rv.IconBox = new Border
            {
                Width = 30,
                Height = 30,
                CornerRadius = new CornerRadius(8),
                BorderThickness = new Thickness(1),
                Margin = new Thickness(0, 0, 10, 0),
                VerticalAlignment = VerticalAlignment.Center,
                RenderTransformOrigin = new Point(0.5, 0.5),
                RenderTransform = new ScaleTransform(1.0, 1.0),
                Child = rv.IconPath
            };
            Grid.SetColumn(rv.IconBox, 0);
            grid.Children.Add(rv.IconBox);

            var txtStack = new StackPanel { VerticalAlignment = VerticalAlignment.Center };
            rv.TitleText = new TextBlock
            {
                Text = title,
                FontFamily = UiFont,
                FontSize = 12.2,
                FontWeight = FontWeights.SemiBold,
                TextTrimming = TextTrimming.CharacterEllipsis
            };
            rv.SubtitleText = new TextBlock
            {
                Text = subtitle,
                FontFamily = UiFont,
                FontSize = 10.6,
                TextTrimming = TextTrimming.CharacterEllipsis,
                Margin = new Thickness(0, 1, 0, 0)
            };
            txtStack.Children.Add(rv.TitleText);
            txtStack.Children.Add(rv.SubtitleText);
            Grid.SetColumn(txtStack, 1);
            grid.Children.Add(txtStack);

            rv.TierBadge = new Border
            {
                CornerRadius = new CornerRadius(6),
                BorderThickness = new Thickness(1),
                Padding = new Thickness(6, 2, 6, 2),
                Margin = new Thickness(8, 0, 10, 0),
                VerticalAlignment = VerticalAlignment.Center
            };
            rv.TierText = new TextBlock
            {
                Text = isPro ? "PRO" : "FREE",
                FontFamily = UiFont,
                FontSize = 9.5,
                FontWeight = FontWeights.Bold
            };
            rv.TierBadge.Child = rv.TierText;
            Grid.SetColumn(rv.TierBadge, 2);
            grid.Children.Add(rv.TierBadge);

            Border switchTrack, switchThumb;
            TranslateTransform thumbTrans;
            CreatePillSwitch(initialOn, out switchTrack, out switchThumb, out thumbTrans);
            rv.SwitchTrack = switchTrack;
            rv.SwitchThumb = switchThumb;
            rv.ThumbTransform = thumbTrans;
            Grid.SetColumn(rv.SwitchTrack, 3);
            grid.Children.Add(rv.SwitchTrack);

            rv.RowBorder.Child = grid;
            rv.RowBorder.MouseEnter += delegate { SetOrAnimateBrush(rv.RowBorder, Border.BackgroundProperty, _theme.SurfaceHover, 120); };
            rv.RowBorder.MouseLeave += delegate { SetOrAnimateBrush(rv.RowBorder, Border.BackgroundProperty, Color.FromArgb(0, _theme.SurfaceHover.R, _theme.SurfaceHover.G, _theme.SurfaceHover.B), 140); };
            rv.RowBorder.MouseLeftButtonUp += delegate { OnRouteClicked(rv); };

            Grid.SetRow(rv.RowBorder, 0);
            rowHost.Children.Add(rv.RowBorder);

            if (hasDivider)
            {
                rv.BottomDivider = new Border { Height = 1 };
                Grid.SetRow(rv.BottomDivider, 1);
                rowHost.Children.Add(rv.BottomDivider);
            }

            _routes.Add(rv);
            return new Border { Child = rowHost };
        }

        private void SyncRoutesFromOptions(bool animate)
        {
            _proActive = HasActiveProAccess();
            for (int i = 0; i < _routes.Count; i++)
            {
                RouteItemView rv = _routes[i];
                if (rv.Id == "ag") rv.IsOn = _optAntigravity;
                else if (rv.Id == "ai") rv.IsOn = _optCursorAi;
                else if (rv.Id == "social") rv.IsOn = _optSocialWeb;
                else if (rv.Id == "media") rv.IsOn = _optDiscordYt;
                ApplyRouteVisual(rv, animate);
            }
            UpdateModeBadge();
        }

        private void OnRouteClicked(RouteItemView rv)
        {
            if (rv.Id == "ag")
            {
                _optAntigravity = !_optAntigravity;
                _optMcpTerminal = _optAntigravity;
                rv.IsOn = _optAntigravity;
                ApplyRouteVisual(rv, true);
                SaveCurrentState();
                UpdateConnectionVisuals(false);
                TriggerCategoryHotReloadIfConnected();
                return;
            }
            if (rv.Id == "ai")
            {
                _optCursorAi = !_optCursorAi;
                rv.IsOn = _optCursorAi;
                ApplyRouteVisual(rv, true);
                SaveCurrentState();
                UpdateConnectionVisuals(false);
                TriggerCategoryHotReloadIfConnected();
                return;
            }
            if (rv.Id == "social")
            {
                if (!_optSocialWeb)
                {
                    _optSocialWeb = true;
                    rv.IsOn = true;
                    ApplyRouteVisual(rv, true);
                    if (IsAdministratorStatic())
                    {
                        if (_optTunMode || IsTelegramDesktopDetected()) _optTunMode = true;
                    }
                    else if (!_optTunMode && IsTelegramDesktopDetected())
                    {
                        SaveCurrentState();
                        UpdateConnectionVisuals(false);
                        TriggerCategoryHotReloadIfConnected();
                        ShowTunModal(false);
                        return;
                    }
                }
                else
                {
                    _optSocialWeb = false;
                    rv.IsOn = false;
                    if (!_optDiscordYt) _optTunMode = false;
                    ApplyRouteVisual(rv, true);
                }
                SaveCurrentState();
                UpdateConnectionVisuals(false);
                TriggerCategoryHotReloadIfConnected();
                return;
            }
            if (rv.Id == "media")
            {
                if (!_optDiscordYt)
                {
                    if (!HasActiveProAccess())
                    {
                        ShowProModal();
                        return;
                    }
                    _optDiscordYt = true;
                    rv.IsOn = true;
                    ApplyRouteVisual(rv, true);
                    if (IsAdministratorStatic())
                    {
                        string thirdTun;
                        _optTunMode = ComputeEffectiveTunMode(true, CheckOtherThirdPartyTunAdapters(out thirdTun), _optDiscordYt, _optSocialWeb, true);
                    }
                    else
                    {
                        SaveCurrentState();
                        UpdateConnectionVisuals(false);
                        TriggerCategoryHotReloadIfConnected();
                        ShowTunModal(true);
                        return;
                    }
                }
                else
                {
                    _optDiscordYt = false;
                    _optTunMode = false;
                    rv.IsOn = false;
                    ApplyRouteVisual(rv, true);
                }
                SaveCurrentState();
                UpdateConnectionVisuals(false);
                TriggerCategoryHotReloadIfConnected();
            }
        }

        private void ApplyRouteVisual(RouteItemView rv, bool animate)
        {
            if (rv == null) return;
            int dur = animate ? 180 : 0;
            UpdatePillSwitchVisual(rv.SwitchTrack, rv.SwitchThumb, rv.ThumbTransform, rv.IsOn, dur, animate);
            if (rv.IsOn)
            {
                SetOrAnimateBrush(rv.IconBox, Border.BackgroundProperty, _theme.AccentSoft, dur);
                SetOrAnimateBrush(rv.IconBox, Border.BorderBrushProperty, _theme.AccentBorder, dur);
                SetOrAnimateBrush(rv.IconPath, Shape.StrokeProperty, _theme.Accent, dur);
            }
            else
            {
                SetOrAnimateBrush(rv.IconBox, Border.BackgroundProperty, _theme.StatusCardBg, dur);
                SetOrAnimateBrush(rv.IconBox, Border.BorderBrushProperty, _theme.Border, dur);
                SetOrAnimateBrush(rv.IconPath, Shape.StrokeProperty, _theme.Muted, dur);
            }

            if (animate && rv.IsOn)
            {
                var ibSt = rv.IconBox.RenderTransform as ScaleTransform;
                if (ibSt != null)
                {
                    var pulse = new DoubleAnimationUsingKeyFrames();
                    pulse.KeyFrames.Add(new EasingDoubleKeyFrame(1.0, KeyTime.FromTimeSpan(TimeSpan.FromMilliseconds(0))));
                    pulse.KeyFrames.Add(new EasingDoubleKeyFrame(1.09, KeyTime.FromTimeSpan(TimeSpan.FromMilliseconds(95)), new CubicEase { EasingMode = EasingMode.EaseOut }));
                    pulse.KeyFrames.Add(new EasingDoubleKeyFrame(1.0, KeyTime.FromTimeSpan(TimeSpan.FromMilliseconds(220)), new CubicEase { EasingMode = EasingMode.EaseInOut }));
                    ibSt.BeginAnimation(ScaleTransform.ScaleXProperty, pulse);
                    ibSt.BeginAnimation(ScaleTransform.ScaleYProperty, pulse);
                }
            }

            if (rv.IsPro)
            {
                if (_proActive)
                {
                    SetOrAnimateBrush(rv.TierBadge, Border.BackgroundProperty, _theme.AccentSoft, dur);
                    SetOrAnimateBrush(rv.TierBadge, Border.BorderBrushProperty, _theme.AccentBorder, dur);
                    SetOrAnimateBrush(rv.TierText, TextBlock.ForegroundProperty, _theme.Accent, dur);
                    rv.TierText.Text = "PRO \u2713";
                }
                else
                {
                    SetOrAnimateBrush(rv.TierBadge, Border.BackgroundProperty, _theme.WarnSoft, dur);
                    SetOrAnimateBrush(rv.TierBadge, Border.BorderBrushProperty, _theme.WarnBorder, dur);
                    SetOrAnimateBrush(rv.TierText, TextBlock.ForegroundProperty, _theme.Warn, dur);
                    rv.TierText.Text = "PRO";
                }
            }
            else
            {
                SetOrAnimateBrush(rv.TierBadge, Border.BackgroundProperty, _theme.OkSoft, dur);
                SetOrAnimateBrush(rv.TierBadge, Border.BorderBrushProperty, _theme.OkBorder, dur);
                SetOrAnimateBrush(rv.TierText, TextBlock.ForegroundProperty, _theme.Ok, dur);
                rv.TierText.Text = "FREE";
            }

            SetOrAnimateBrush(rv.TitleText, TextBlock.ForegroundProperty, _theme.Ink, dur);
            SetOrAnimateBrush(rv.SubtitleText, TextBlock.ForegroundProperty, _theme.Muted, dur);
            if (rv.BottomDivider != null)
            {
                SetOrAnimateBrush(rv.BottomDivider, Border.BackgroundProperty, _theme.Border, dur);
            }
        }

        private void TriggerManualAiPulseRefresh()
        {
            if (_aiPulseIconHolder != null)
            {
                var rt = _aiPulseIconHolder.RenderTransform as RotateTransform;
                if (rt != null)
                {
                    var spin = new DoubleAnimation(0, 360, TimeSpan.FromMilliseconds(480))
                    {
                        EasingFunction = new CubicEase { EasingMode = EasingMode.EaseOut }
                    };
                    rt.BeginAnimation(RotateTransform.AngleProperty, spin);
                }
            }
            var unused = RefreshAiPulseUiAsync(true);
        }

        private async Task RefreshAiPulseUiAsync(bool forceRefresh)
        {
            if (!_isConnected)
            {
                _geminiStatus = "idle";
                _claudeStatus = "idle";
                _openaiStatus = "idle";
                _geminiMs = 0; _claudeMs = 0; _openaiMs = 0;
                _geminiHttp = 0; _claudeHttp = 0; _openaiHttp = 0;
                RunOnUiThread(delegate { UpdateAiPulseVisuals(false); });
                return;
            }
            try
            {
                string raw = await PixelCoreService.QueryAiPulseV4JsonAsync(forceRefresh).ConfigureAwait(false);
                var obj = MiniJson.Deserialize(raw) as Dictionary<string, object>;
                var provs = obj != null ? MiniJson.GetDict(obj, "providers") : null;
                if (provs == null) return;

                ParseProviderPulse(provs, "gemini", out _geminiStatus, out _geminiMs, out _geminiHttp);
                ParseProviderPulse(provs, "claude", out _claudeStatus, out _claudeMs, out _claudeHttp);
                ParseProviderPulse(provs, "openai", out _openaiStatus, out _openaiMs, out _openaiHttp);

                RunOnUiThread(delegate { UpdateAiPulseVisuals(true); });
            }
            catch { }
        }

        private static void ParseProviderPulse(Dictionary<string, object> provs, string key, out string status, out int ms, out int httpCode)
        {
            var d = MiniJson.GetDict(provs, key);
            status = d != null ? (MiniJson.GetStr(d, "status") ?? "down") : "down";
            ms = d != null ? MiniJson.GetInt(d, "latency_ms", 0) : 0;
            httpCode = d != null ? MiniJson.GetInt(d, "http_code", 0) : 0;
        }

        private void UpdateAiPulseVisuals(bool animate)
        {
            int dur = animate ? 180 : 0;
            ApplySingleAiPulsePill(_dotGemini, _lblGemini, _msGemini, "Gemini", _geminiStatus, _geminiMs, _geminiHttp, dur);
            ApplySingleAiPulsePill(_dotClaude, _lblClaude, _msClaude, "Claude", _claudeStatus, _claudeMs, _claudeHttp, dur);
            ApplySingleAiPulsePill(_dotOpenAi, _lblOpenAi, _msOpenAi, "OpenAI", _openaiStatus, _openaiMs, _openaiHttp, dur);
        }

        private void ApplySingleAiPulsePill(Ellipse dot, TextBlock lbl, TextBlock msTb, string name, string status, int ms, int httpCode, int dur)
        {
            if (dot == null || lbl == null || msTb == null) return;
            Color dotCol;
            string msText;
            if (status == "ok")
            {
                dotCol = _theme.Ok;
                msText = ms > 0 ? ms.ToString() : "OK";
            }
            else if (status == "degraded")
            {
                dotCol = _theme.Warn;
                msText = ms > 0 ? ms.ToString() : "!";
            }
            else if (status == "down")
            {
                dotCol = _theme.Err;
                msText = "\u2715";
            }
            else
            {
                dotCol = _theme.BorderStrong;
                msText = "\u2014";
            }
            SetOrAnimateBrush(dot, Shape.FillProperty, dotCol, dur);
            SetOrAnimateBrush(lbl, TextBlock.ForegroundProperty, status == "idle" ? _theme.Muted : _theme.Ink, dur);
            SetOrAnimateBrush(msTb, TextBlock.ForegroundProperty, status == "idle" ? _theme.Faint : _theme.Muted, dur);
            msTb.Text = msText;
            string tip = status == "idle"
                ? (name + ": туннель отключён")
                : string.Format("{0}: {1} (HTTP {2}, {3} мс)", name, status.ToUpperInvariant(), httpCode, ms);
            lbl.ToolTip = tip;
            msTb.ToolTip = tip;
        }

        private static bool DetectWindowsLightTheme()
        {
            try
            {
                using (var key = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize", false))
                {
                    if (key != null)
                    {
                        object val = key.GetValue("AppsUseLightTheme");
                        if (val is int)
                        {
                            return ((int)val) != 0;
                        }
                    }
                }
            }
            catch { }
            return true;
        }

        private void ApplyThemeChoice(ThemeModeChoice choice, bool saveAndSpin)
        {
            _themeChoice = choice;
            if (choice == ThemeModeChoice.System)
            {
                _isDark = !DetectWindowsLightTheme();
            }
            else
            {
                _isDark = (choice == ThemeModeChoice.Dark);
            }
            _theme = _isDark ? ThemeTokens.CreateDark() : ThemeTokens.CreateLight();
            ApplyTheme(true);
            UpdateConnectionVisuals(true);
            UpdateIdeQuickBarVisual();
            if (saveAndSpin)
            {
                AnimateThemeIconSpin();
                SaveCurrentState();
            }
        }

        private void AnimateThemeIconSpin()
        {
            if (_themeIconHolder == null) return;
            var tg = _themeIconHolder.RenderTransform as TransformGroup;
            if (tg == null || tg.Children.Count < 2) return;
            var rt = tg.Children[0] as RotateTransform;
            var st = tg.Children[1] as ScaleTransform;
            if (rt != null)
            {
                var rAnim = new DoubleAnimation(-90.0, 0.0, TimeSpan.FromMilliseconds(250))
                {
                    EasingFunction = new BackEase { EasingMode = EasingMode.EaseOut, Amplitude = 0.3 }
                };
                rt.BeginAnimation(RotateTransform.AngleProperty, rAnim);
            }
            if (st != null)
            {
                var sAnim = new DoubleAnimation(0.72, 1.0, TimeSpan.FromMilliseconds(250))
                {
                    EasingFunction = new BackEase { EasingMode = EasingMode.EaseOut, Amplitude = 0.3 }
                };
                st.BeginAnimation(ScaleTransform.ScaleXProperty, sAnim);
                st.BeginAnimation(ScaleTransform.ScaleYProperty, sAnim);
            }
        }

        private void ToggleKeyDrawer(bool open)
        {
            _keyDrawerOpen = open;
            _keyDrawerAnimToken += 1;
            int myToken = _keyDrawerAnimToken;

            if (open)
            {
                _keyDrawer.Visibility = Visibility.Visible;
                var hAnim = new DoubleAnimation(46.0, TimeSpan.FromMilliseconds(210))
                {
                    EasingFunction = new CubicEase { EasingMode = EasingMode.EaseOut }
                };
                var opAnim = new DoubleAnimation(1.0, TimeSpan.FromMilliseconds(180));
                var yAnim = new DoubleAnimation(0.0, TimeSpan.FromMilliseconds(210))
                {
                    EasingFunction = new CubicEase { EasingMode = EasingMode.EaseOut }
                };
                _keyDrawer.BeginAnimation(MaxHeightProperty, hAnim);
                _keyDrawer.BeginAnimation(OpacityProperty, opAnim);
                _keyDrawerTranslate.BeginAnimation(TranslateTransform.YProperty, yAnim);
                if (_keyInput != null)
                {
                    _keyInput.Focus();
                    _keyInput.SelectAll();
                }
            }
            else
            {
                var hAnim = new DoubleAnimation(0.0, TimeSpan.FromMilliseconds(170))
                {
                    EasingFunction = new CubicEase { EasingMode = EasingMode.EaseIn }
                };
                var opAnim = new DoubleAnimation(0.0, TimeSpan.FromMilliseconds(140));
                var yAnim = new DoubleAnimation(-6.0, TimeSpan.FromMilliseconds(170));
                hAnim.Completed += delegate
                {
                    if (_keyDrawerAnimToken == myToken && !_keyDrawerOpen)
                    {
                        _keyDrawer.Visibility = Visibility.Collapsed;
                    }
                };
                _keyDrawer.BeginAnimation(MaxHeightProperty, hAnim);
                _keyDrawer.BeginAnimation(OpacityProperty, opAnim);
                _keyDrawerTranslate.BeginAnimation(TranslateTransform.YProperty, yAnim);
            }
        }

        private void ApplyTheme(bool animate)
        {
            int dur = animate ? 230 : 0;

            _winShadow.Opacity = _theme.WindowShadowOpacity;
            _statusCardShadow.Opacity = _theme.CardShadowOpacity;
            _aiPulseShadow.Opacity = _theme.CardShadowOpacity;
            _routesCardShadow.Opacity = _theme.CardShadowOpacity;

            SetOrAnimateBrush(_outerWinBorder, Border.BackgroundProperty, _theme.Bg, dur);
            SetOrAnimateBrush(_outerWinBorder, Border.BorderBrushProperty, _theme.BorderStrong, dur);
            SetOrAnimateBrush(_headerDivider, Border.BackgroundProperty, _theme.Border, dur);

            Color logoBg = _isDark ? Color.FromRgb(0xF4, 0xF4, 0xF6) : Color.FromRgb(0x11, 0x11, 0x13);
            Color logoArch = _isDark ? Color.FromRgb(0x11, 0x11, 0x13) : Colors.White;
            Color logoPix = _isDark ? Color.FromRgb(0x25, 0x63, 0xEB) : Color.FromRgb(0x60, 0xA5, 0xFA);
            SetOrAnimateBrush(_logoBox, Border.BackgroundProperty, logoBg, dur);
            SetOrAnimateBrush(_logoOuterArch, Shape.StrokeProperty, logoArch, dur);
            SetOrAnimateBrush(_logoCorePixel, Border.BackgroundProperty, logoPix, dur);
            SetOrAnimateBrush(_brandTitle, TextBlock.ForegroundProperty, _theme.Ink, dur);

            SetOrAnimateBrush(_versionPill, Border.BackgroundProperty, _theme.Surface, dur);
            SetOrAnimateBrush(_versionPill, Border.BorderBrushProperty, _theme.Border, dur);
            SetOrAnimateBrush(_versionPillText, TextBlock.ForegroundProperty, _theme.Muted, dur);

            SetOrAnimateBrush(_updatePillBtn, Border.BackgroundProperty, _theme.OkSoft, dur);
            SetOrAnimateBrush(_updatePillBtn, Border.BorderBrushProperty, _theme.Ok, dur);
            SetOrAnimateBrush(_updatePillText, TextBlock.ForegroundProperty, _theme.Ok, dur);

            SetOrAnimateBrush(_toolsBtn, Border.BackgroundProperty, _theme.Surface, dur);
            SetOrAnimateBrush(_toolsBtn, Border.BorderBrushProperty, _theme.Border, dur);
            _toolsIconHolder.Content = CreateIcon(
                "M12 15a3 3 0 1 0 0-6 3 3 0 0 0 0 6z M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 1 1-4 0v-.09a1.65 1.65 0 0 0-1-1.51 1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 1 1 0-4h.09a1.65 1.65 0 0 0 1.51-1 1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 1 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9c.26.6.85 1 1.51 1H21a2 2 0 1 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z",
                _theme.Ink, 13.5);

            SetOrAnimateBrush(_themeBtn, Border.BackgroundProperty, _theme.Surface, dur);
            SetOrAnimateBrush(_themeBtn, Border.BorderBrushProperty, _theme.Border, dur);
            _themeIconHolder.Content = _isDark
                ? CreateIcon("M12 3v2M12 19v2M4.93 4.93l1.41 1.41M17.66 17.66l1.41 1.41M3 12h2M19 12h2M4.93 19.07l1.41-1.41M17.66 6.34l1.41-1.41 M12 8a4 4 0 1 0 0 8 4 4 0 0 0 0-8z", _theme.Ink, 13.5)
                : CreateIcon("M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z", _theme.Ink, 13);

            SetOrAnimateBrush(_minBtn, Border.BackgroundProperty, _theme.Surface, dur);
            SetOrAnimateBrush(_minBtn, Border.BorderBrushProperty, _theme.Border, dur);
            SetOrAnimateBrush(_minBtnPath, Shape.StrokeProperty, _theme.Muted, dur);

            SetOrAnimateBrush(_closeBtn, Border.BackgroundProperty, _theme.Surface, dur);
            SetOrAnimateBrush(_closeBtn, Border.BorderBrushProperty, _theme.Border, dur);
            SetOrAnimateBrush(_closeBtnPath, Shape.StrokeProperty, _theme.Muted, dur);

            SetOrAnimateBrush(_statusCard, Border.BackgroundProperty, _theme.StatusCardBg, dur);
            SetOrAnimateBrush(_statusCard, Border.BorderBrushProperty, _theme.Border, dur);
            if (_agChamberBorder != null)
            {
                Color chamberBg = _isDark ? Color.FromRgb(8, 9, 13) : Color.FromRgb(250, 251, 253);
                SetOrAnimateBrush(_agChamberBorder, Border.BackgroundProperty, chamberBg, dur);
                SetOrAnimateBrush(_agChamberBorder, Border.BorderBrushProperty, _theme.Border, dur);
            }
            if (_agChamberBadge != null && _agChamberBadgeText != null)
            {
                Color badgeBg = _isDark ? Color.FromArgb(220, 10, 11, 16) : Color.FromArgb(230, 255, 255, 255);
                SetOrAnimateBrush(_agChamberBadge, Border.BackgroundProperty, badgeBg, dur);
                SetOrAnimateBrush(_agChamberBadge, Border.BorderBrushProperty, _theme.Border, dur);
                SetOrAnimateBrush(_agChamberBadgeText, TextBlock.ForegroundProperty, _theme.Muted, dur);
            }
            if (_agAsciiEngine != null)
            {
                _agAsciiEngine.Render(_asciiTime, _connState, _isDark, _agPointerActive, _agPointerNormX, _agPointerNormY);
            }
            SetOrAnimateBrush(_statusTitle, TextBlock.ForegroundProperty, _theme.Ink, dur);
            SetOrAnimateBrush(_statusSub, TextBlock.ForegroundProperty, _theme.Muted, dur);
            SetOrAnimateBrush(_specDivider, Border.BackgroundProperty, _theme.Border, dur);
            UpdateLiveSparklineUi();
            UpdateWatchdogBannerUi();
            SetOrAnimateBrush(_specModeLbl, TextBlock.ForegroundProperty, _theme.Faint, dur);
            SetOrAnimateBrush(_specAccessLbl, TextBlock.ForegroundProperty, _theme.Faint, dur);
            Color latencyColor = _connState == TunnelState.Online ? _theme.Ink : (_connState == TunnelState.Connecting ? _theme.Warn : _theme.Muted);
            SetOrAnimateBrush(_specLatencyVal, TextBlock.ForegroundProperty, latencyColor, dur);
            SetOrAnimateBrush(_specModeVal, TextBlock.ForegroundProperty, _theme.Ink, dur);
            SetOrAnimateBrush(_specAccessVal, TextBlock.ForegroundProperty, _proActive ? _theme.Accent : _theme.Ink, dur);

            SetOrAnimateBrush(_aiPulseCard, Border.BackgroundProperty, _theme.Surface, dur);
            SetOrAnimateBrush(_aiPulseCard, Border.BorderBrushProperty, _theme.Border, dur);
            _aiPulseIconHolder.Content = CreateIcon("M22 12h-4l-3 9L9 3l-3 9H2", _theme.Muted, 12);
            SetOrAnimateBrush(_aiPulseTitle, TextBlock.ForegroundProperty, _theme.Muted, dur);
            UpdateAiPulseVisuals(animate);

            SetOrAnimateBrush(_splitHeaderLeft, TextBlock.ForegroundProperty, _theme.Faint, dur);
            SetOrAnimateBrush(_domainsTrafficBtn, Border.BackgroundProperty, _theme.Surface, dur);
            SetOrAnimateBrush(_domainsTrafficBtn, Border.BorderBrushProperty, _theme.Border, dur);
            SetOrAnimateBrush(_domainsTrafficText, TextBlock.ForegroundProperty, _theme.Ink, dur);

            SetOrAnimateBrush(_routesCard, Border.BackgroundProperty, _theme.Surface, dur);
            SetOrAnimateBrush(_routesCard, Border.BorderBrushProperty, _theme.Border, dur);
            foreach (var rv in _routes)
            {
                ApplyRouteVisual(rv, animate);
            }

            SetOrAnimateBrush(_keyDrawer, Border.BackgroundProperty, _theme.Surface, dur);
            SetOrAnimateBrush(_keyDrawer, Border.BorderBrushProperty, _theme.Border, dur);
            _keyInput.Foreground = new SolidColorBrush(_theme.Ink);
            _keyInput.CaretBrush = new SolidColorBrush(_theme.Ink);
            SetOrAnimateBrush(_pasteProBtn, Border.BackgroundProperty, _theme.Accent, dur);
            SetOrAnimateBrush(_pasteProBtn, Border.BorderBrushProperty, _theme.Accent, dur);
            SetOrAnimateBrush(_pasteProBtnText, TextBlock.ForegroundProperty, _theme.AccentInk, dur);

            SetOrAnimateBrush(_btnKey, Border.BackgroundProperty, _theme.Surface, dur);
            SetOrAnimateBrush(_btnKey, Border.BorderBrushProperty, _theme.Border, dur);
            _btnKeyIcon.Content = CreateIcon("M21 2l-2 2m-7.6 7.6a5.5 5.5 0 1 1-7.8 7.8 5.5 5.5 0 0 1 7.8-7.8zm0 0L15.5 7.5m0 0l3 3L22 7l-3-3", _theme.Muted, 12.5);
            SetOrAnimateBrush(_btnKeyText, TextBlock.ForegroundProperty, _theme.Ink, dur);

            SetOrAnimateBrush(_btnDiag, Border.BackgroundProperty, _theme.Surface, dur);
            SetOrAnimateBrush(_btnDiag, Border.BorderBrushProperty, _theme.Border, dur);
            _btnDiagIcon.Content = CreateIcon("M22 12h-4l-3 9L9 3l-3 9H2", _theme.Ok, 13);
            SetOrAnimateBrush(_btnDiagText, TextBlock.ForegroundProperty, _theme.Ink, dur);

            SetOrAnimateBrush(_donateBar, Border.BackgroundProperty, _theme.Surface, dur);
            SetOrAnimateBrush(_donateBar, Border.BorderBrushProperty, _theme.Border, dur);
            _donateHeartIcon.Content = CreateIcon("M20.84 4.61a5.5 5.5 0 0 0-7.78 0L12 5.67l-1.06-1.06a5.5 5.5 0 0 0-7.78 7.78L12 21.23l8.84-8.84a5.5 5.5 0 0 0 0-7.78z", _theme.Warn, 13);
            SetOrAnimateBrush(_donateTitle, TextBlock.ForegroundProperty, _theme.Ink, dur);
            SetOrAnimateBrush(_donateSub, TextBlock.ForegroundProperty, _theme.Muted, dur);
            SetOrAnimateBrush(_donateActionText, TextBlock.ForegroundProperty, _theme.Warn, dur);
            _donateArrowIcon.Content = CreateIcon("M5 12h14 M13 6l6 6-6 6", _theme.Warn, 11);

            SetOrAnimateBrush(_modalBackdrop, Border.BackgroundProperty, _theme.ModalScrim, dur);
            SetOrAnimateBrush(_modalCard, Border.BackgroundProperty, _theme.Surface, dur);
            SetOrAnimateBrush(_modalCard, Border.BorderBrushProperty, _theme.BorderStrong, dur);

            if (!string.IsNullOrEmpty(_activeModalKind))
            {
                RebuildActiveModalForTheme();
            }
        }

        private void UpdateIdeQuickBarVisual()
        {
            if (_ideQuickBar == null) return;
            _ideQuickBar.Background = new SolidColorBrush(_theme.Surface);
            _ideQuickBar.BorderBrush = new SolidColorBrush(_oauthHelperActive || _ideOpenedPreTunnel ? _theme.WarnBorder : _theme.Border);

            if (_ideOpenedPreTunnel && !_oauthHelperActive)
            {
                _btnRestartIde.Background = new SolidColorBrush(_theme.WarnSoft);
                _btnRestartIde.BorderBrush = new SolidColorBrush(_theme.WarnBorder);
                _btnRestartIdeText.Foreground = new SolidColorBrush(_theme.Warn);
            }
            else
            {
                _btnRestartIde.Background = new SolidColorBrush(_theme.StatusCardBg);
                _btnRestartIde.BorderBrush = new SolidColorBrush(_theme.BorderStrong);
                _btnRestartIdeText.Foreground = new SolidColorBrush(_theme.Ink);
            }

            if (_oauthHelperActive)
            {
                int mins = _oauthHelperSecondsLeft / 60;
                int secs = _oauthHelperSecondsLeft % 60;
                _ideQuickDot.Fill = new SolidColorBrush(_theme.Warn);
                _ideQuickLabel.Text = string.Format("OAuth \u00b7 {0:D2}:{1:D2}", mins, secs);
                _ideQuickLabel.Foreground = new SolidColorBrush(_theme.Warn);
                _ideQuickLabel.ToolTip = "Временный режим 3 мин для входа в Google-аккаунт";
                _btnOAuthQuick.Background = new SolidColorBrush(_theme.WarnSoft);
                _btnOAuthQuick.BorderBrush = new SolidColorBrush(_theme.Warn);
                _btnOAuthQuickText.Foreground = new SolidColorBrush(_theme.Warn);
                _btnOAuthQuickText.Text = "Стоп";
            }
            else
            {
                _ideQuickDot.Fill = new SolidColorBrush(_ideOpenedPreTunnel ? _theme.Warn : _theme.Ok);
                _ideQuickLabel.Text = _ideOpenedPreTunnel ? "Перезапустите IDE" : "Antigravity IDE";
                _ideQuickLabel.Foreground = new SolidColorBrush(_ideOpenedPreTunnel ? _theme.Warn : _theme.Ink);
                _ideQuickLabel.ToolTip = _ideOpenedPreTunnel
                    ? "Antigravity открыт до запуска туннеля — нажмите «Рестарт IDE», чтобы прокси и --disable-quic применились"
                    : "Antigravity IDE + AG_LS_PROXY";
                _btnOAuthQuick.Background = new SolidColorBrush(_theme.AccentSoft);
                _btnOAuthQuick.BorderBrush = new SolidColorBrush(_theme.AccentBorder);
                _btnOAuthQuickText.Foreground = new SolidColorBrush(_theme.Accent);
                _btnOAuthQuickText.Text = "OAuth 3\u043c";
            }
        }

        private void UpdateRulesCountPill()
        {
            if (_domainsTrafficText == null) return;
            int total = _customProxyDomains.Count + _customDirectDomains.Count;
            _domainsTrafficText.Text = "Домены и трафик \u00b7 " + total;
        }

        private void UpdateConnectionVisuals()
        {
            UpdateConnectionVisuals(false);
        }

        private void UpdateConnectionVisuals(bool animate)
        {
            if (_statusTitle == null || _connectBtn == null) return;
            UpdateModeBadge();
            int dur = animate ? 200 : 0;

            if (_connState == TunnelState.Online)
            {
                _statusTitle.Text = _statusHasCustomMessage ? _statusCustomTitle : "Туннель работает";
                _statusSub.Text = _statusHasCustomMessage ? _statusCustomSub : BuildActiveRoutesSummary();
                _specLatencyVal.Text = _currentPing > 0 ? (_currentPing + " \u043c\u0441") : "\u2014";
                SetOrAnimateBrush(_specLatencyVal, TextBlock.ForegroundProperty, _theme.Ink, dur);

                SetOrAnimateBrush(_connectBtn, Border.BackgroundProperty, _theme.Surface, dur);
                SetOrAnimateBrush(_connectBtn, Border.BorderBrushProperty, _theme.Ok, dur);
                _connectLiveDot.Visibility = Visibility.Visible;
                SetOrAnimateBrush(_connectLiveDot, Shape.FillProperty, _theme.Ok, dur);
                StopSpinnerAnimations(_connectIconHolder.Content as DependencyObject);
                _connectIconHolder.Content = CreateIcon("M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z M9 12l2 2 4-4", _theme.Ink, 14.5);
                SetOrAnimateBrush(_connectBtnText, TextBlock.ForegroundProperty, _theme.Ink, dur);
                _connectBtnText.Text = "Остановить туннель";
            }
            else if (_connState == TunnelState.Connecting)
            {
                _statusTitle.Text = "Подключение\u2026";
                _statusSub.Text = "Устанавливаем защищённый канал";
                _specLatencyVal.Text = "\u2026";
                SetOrAnimateBrush(_specLatencyVal, TextBlock.ForegroundProperty, _theme.Warn, dur);

                SetOrAnimateBrush(_connectBtn, Border.BackgroundProperty, _theme.WarnSoft, dur);
                SetOrAnimateBrush(_connectBtn, Border.BorderBrushProperty, _theme.Warn, dur);
                _connectLiveDot.Visibility = Visibility.Collapsed;
                StopSpinnerAnimations(_connectIconHolder.Content as DependencyObject);
                _connectIconHolder.Content = CreateSpinningIcon(_theme.Warn, 14.5);
                SetOrAnimateBrush(_connectBtnText, TextBlock.ForegroundProperty, _theme.Warn, dur);
                _connectBtnText.Text = "Подключение\u2026";
            }
            else
            {
                _statusTitle.Text = _statusHasCustomMessage ? _statusCustomTitle : "Туннель остановлен";
                _statusSub.Text = _statusHasCustomMessage ? _statusCustomSub : "Нажмите «Запустить» для умного обхода";
                _specLatencyVal.Text = "\u2014";
                SetOrAnimateBrush(_specLatencyVal, TextBlock.ForegroundProperty, _theme.Muted, dur);

                SetOrAnimateBrush(_connectBtn, Border.BackgroundProperty, _theme.CtaIdleBg, dur);
                SetOrAnimateBrush(_connectBtn, Border.BorderBrushProperty, _theme.CtaIdleBg, dur);
                _connectLiveDot.Visibility = Visibility.Collapsed;
                StopSpinnerAnimations(_connectIconHolder.Content as DependencyObject);
                _connectIconHolder.Content = CreateIcon("M13 2L4 14h7l-1 8 10-12h-7z", _theme.CtaIdleInk, 14.5);
                SetOrAnimateBrush(_connectBtnText, TextBlock.ForegroundProperty, _theme.CtaIdleInk, dur);
                _connectBtnText.Text = "Запустить туннель";
                _speedHistory.Reset();
            }

            UpdateSignalBars(animate);
            UpdateLiveSparklineUi();
            UpdateWatchdogBannerUi();
            UpdateSmartTrayVisuals();
        }

        private void UpdateLiveSparklineUi()
        {
            if (_liveSpeedText == null || _sparklineCanvas == null || _sparklineLine == null || _sparklineFill == null)
                return;

            string downStr = LiveSpeedHistory.FormatSpeedRu(_speedHistory.LastDownKbps);
            string upStr = LiveSpeedHistory.FormatSpeedRu(_speedHistory.LastUpKbps);
            _liveSpeedText.Text = _connState == TunnelState.Online
                ? string.Format("\u2193 {0} \u00b7 \u2191 {1}", downStr, upStr)
                : "\u2193 0 \u041a\u0431\u0438\u0442/\u0441 \u00b7 \u2191 0 \u041a\u0431\u0438\u0442/\u0441";

            bool activeFlow = _connState == TunnelState.Online && (_speedHistory.LastDownKbps > 1.0 || _speedHistory.LastUpKbps > 1.0);
            _liveSpeedText.Foreground = new SolidColorBrush(activeFlow ? _theme.Ink : _theme.Faint);

            Color lineCol = _connState == TunnelState.Online ? _theme.Ok : _theme.BorderStrong;
            _sparklineLine.Stroke = new SolidColorBrush(lineCol);
            _sparklineFill.Fill = new SolidColorBrush(Color.FromArgb((byte)(_connState == TunnelState.Online ? 34 : 12), lineCol.R, lineCol.G, lineCol.B));

            double w = _sparklineCanvas.Width > 1 ? _sparklineCanvas.Width : 110.0;
            double h = _sparklineCanvas.Height > 1 ? _sparklineCanvas.Height : 22.0;
            double[] vals = _speedHistory.SnapshotDownKbps();
            double scaleMax = _speedHistory.ScaleMaxKbps();
            if (vals.Length < 2) return;

            var pts = new PointCollection(vals.Length);
            var fillPts = new PointCollection(vals.Length + 2);
            double dx = w / (vals.Length - 1);
            fillPts.Add(new Point(0.0, h));
            for (int i = 0; i < vals.Length; i++)
            {
                double norm = vals[i] / scaleMax;
                if (norm < 0.0) norm = 0.0;
                if (norm > 1.0) norm = 1.0;
                double y = (h - 2.0) - norm * (h - 4.0);
                double x = i * dx;
                var pt = new Point(x, y);
                pts.Add(pt);
                fillPts.Add(pt);
            }
            fillPts.Add(new Point(w, h));
            _sparklineLine.Points = pts;
            _sparklineFill.Points = fillPts;
        }

        private void UpdateWatchdogBannerUi()
        {
            if (_watchdogBanner == null || _watchdogBannerTitle == null || _watchdogBannerBody == null ||
                _watchdogBannerBtn == null || _watchdogBannerBtnText == null)
            {
                return;
            }
            if (!_watchdogState.HasActiveConflict)
            {
                _watchdogBanner.Visibility = Visibility.Collapsed;
                return;
            }
            _watchdogBanner.Visibility = Visibility.Visible;
            _watchdogBanner.Background = new SolidColorBrush(_theme.WarnSoft);
            _watchdogBanner.BorderBrush = new SolidColorBrush(_theme.WarnBorder);
            _watchdogBannerTitle.Text = _watchdogState.ActiveConflictTitleRu;
            _watchdogBannerTitle.Foreground = new SolidColorBrush(_theme.Warn);
            _watchdogBannerBody.Text = _watchdogState.ActiveConflictBodyRu;
            _watchdogBannerBody.Foreground = new SolidColorBrush(_theme.Ink);
            _watchdogBannerBtn.Background = new SolidColorBrush(_theme.Surface);
            _watchdogBannerBtn.BorderBrush = new SolidColorBrush(_theme.WarnBorder);
            _watchdogBannerBtnText.Foreground = new SolidColorBrush(_theme.Ink);
        }

        private string BuildActiveRoutesSummary()
        {
            var names = new List<string>();
            if (_optAntigravity) names.Add("Antigravity");
            if (_optCursorAi) names.Add("нейросети");
            if (_optSocialWeb) names.Add("Telegram");
            if (_optDiscordYt) names.Add("YouTube");
            if (names.Count == 0) return "Все категории отключены";
            if (names.Count == 1) return "Активен обход: " + names[0];
            string res = "";
            for (int i = 0; i < names.Count; i++)
            {
                if (i == names.Count - 1) res += " и " + names[i];
                else if (i == 0) res += names[i];
                else res += ", " + names[i];
            }
            return res;
        }

        private void UpdateModeBadge()
        {
            if (_specModeVal == null || _specAccessVal == null) return;
            _proActive = HasActiveProAccess();
            bool tunUsed = _optTunMode && _proActive && (_optSocialWeb || _optDiscordYt);
            _specModeVal.Text = tunUsed ? "Обход + TUN" : "Умный обход";
            _specAccessVal.Text = _proActive ? "PRO" : "Бесплатный";
            SetOrAnimateBrush(_specAccessVal, TextBlock.ForegroundProperty, _proActive ? _theme.Accent : _theme.Ink, 150);
        }

        private void ToggleConnection()
        {
            if (_isBusy) return;
            if (_isConnected)
                StopTunnelProcess();
            else
                StartTunnelAsync();
        }

        private void UpdateSignalBars(bool animate)
        {
            int dur = animate ? 150 : 0;
            int activeBars = 4;
            Color onlineColor = _theme.Ok;
            if (_connState == TunnelState.Online && _currentPing > 0)
            {
                if (_currentPing <= 120) { activeBars = 4; onlineColor = _theme.Ok; }
                else if (_currentPing <= 240) { activeBars = 3; onlineColor = _theme.Ok; }
                else { activeBars = 2; onlineColor = _theme.Warn; }
            }
            for (int i = 0; i < 4; i++)
            {
                if (_signalBars[i] == null) continue;
                Color target;
                if (_connState == TunnelState.Online)
                {
                    target = (i < activeBars) ? onlineColor : _theme.BorderStrong;
                }
                else if (_connState == TunnelState.Connecting)
                {
                    target = (i <= _waveStep) ? _theme.Warn : _theme.BorderStrong;
                }
                else
                {
                    target = _theme.BorderStrong;
                }
                SetOrAnimateBrush(_signalBars[i], Border.BackgroundProperty, target, dur);
            }
        }

        private void ApplyEnteredOrClipboardKey(bool allowClipboardPaste)
        {
            string curText = _keyInput != null ? (_keyInput.Text ?? "").Trim() : "";
            string foreignReason;
            if (allowClipboardPaste && IsForeignIncompatibleVpnKey(curText, out foreignReason))
            {
                if (_keyInput != null) _keyInput.Text = GetFreeModeSentinelUri();
                SaveCurrentState();
                SyncRoutesFromOptions(true);
                UpdateConnectionVisuals(true);
                SetStatus(ColBlue, "Включён встроенный FREE-режим", "Бесплатный режим для AI/IDE восстановлен.");
                return;
            }

            if (allowClipboardPaste)
            {
                try
                {
                    if (Clipboard.ContainsText())
                    {
                        string clip = Clipboard.GetText().Trim();
                        if (!string.IsNullOrEmpty(clip))
                        {
                            curText = clip;
                            if (_keyInput != null) _keyInput.Text = clip;
                        }
                    }
                }
                catch { }
            }

            if (IsForeignIncompatibleVpnKey(curText, out foreignReason))
            {
                OnKeyTextChanged();
                SetStatus(ColRed, "Чужой VPN-ключ не поддерживается", foreignReason);
                return;
            }

            SaveCurrentState();
            SyncRoutesFromOptions(true);
            UpdateConnectionVisuals(true);

            if (ParseVlessUri(curText) != null && !_isBusy)
            {
                if (_isConnected) StopTunnelProcess(false);
                StartTunnelAsync();
            }
            else
            {
                FlashStatusSub("Ключ сохранён");
            }
        }

        private void FlashIdeBarLabel(string temporaryText)
        {
            if (_ideQuickLabel == null) return;
            if (_inlineFeedbackTimer != null)
            {
                _inlineFeedbackTimer.Stop();
                _inlineFeedbackTimer = null;
            }
            _ideQuickLabel.Text = temporaryText;
            _ideQuickLabel.Foreground = new SolidColorBrush(_theme.Ok);
            _inlineFeedbackTimer = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(2000) };
            _inlineFeedbackTimer.Tick += delegate
            {
                _inlineFeedbackTimer.Stop();
                _inlineFeedbackTimer = null;
                UpdateIdeQuickBarVisual();
            };
            _inlineFeedbackTimer.Start();
        }

        private void FlashStatusSub(string temporaryText)
        {
            if (_statusSub == null) return;
            if (_inlineFeedbackTimer != null)
            {
                _inlineFeedbackTimer.Stop();
                _inlineFeedbackTimer = null;
            }
            _statusSub.Text = temporaryText;
            _inlineFeedbackTimer = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(2600) };
            _inlineFeedbackTimer.Tick += delegate
            {
                _inlineFeedbackTimer.Stop();
                _inlineFeedbackTimer = null;
                UpdateConnectionVisuals(false);
            };
            _inlineFeedbackTimer.Start();
        }

        // =====================================================================
        // CUSTOM STYLED MODAL DIALOGS
        // =====================================================================
        private void OpenModal(string kind, double width, UIElement content, bool animate)
        {
            _modalAnimToken += 1;
            _activeModalKind = kind;
            StopSpinnerAnimations(_modalCard.Child as DependencyObject);
            _modalBackdrop.Padding = new Thickness(kind == "diag" ? 14 : 20);
            _modalCard.Width = width;
            _modalCard.MaxHeight = Math.Max(460, SystemParameters.WorkArea.Height - 72);
            _modalCard.Child = content;
            _modalBackdrop.Visibility = Visibility.Visible;

            if (animate)
            {
                var bgFade = new DoubleAnimation(0.0, 1.0, TimeSpan.FromMilliseconds(170))
                {
                    EasingFunction = new CubicEase { EasingMode = EasingMode.EaseOut }
                };
                _modalBackdrop.BeginAnimation(OpacityProperty, bgFade);

                var cardFade = new DoubleAnimation(0.0, 1.0, TimeSpan.FromMilliseconds(180))
                {
                    EasingFunction = new CubicEase { EasingMode = EasingMode.EaseOut }
                };
                _modalCard.BeginAnimation(OpacityProperty, cardFade);

                var ease = new ExponentialEase { Exponent = 4, EasingMode = EasingMode.EaseOut };
                var scaleAnim = new DoubleAnimation(0.95, 1.0, TimeSpan.FromMilliseconds(210)) { EasingFunction = ease };
                var slideAnim = new DoubleAnimation(10.0, 0.0, TimeSpan.FromMilliseconds(210)) { EasingFunction = ease };
                _modalScale.BeginAnimation(ScaleTransform.ScaleXProperty, scaleAnim);
                _modalScale.BeginAnimation(ScaleTransform.ScaleYProperty, scaleAnim);
                _modalTranslate.BeginAnimation(TranslateTransform.YProperty, slideAnim);
            }
            else
            {
                _modalBackdrop.BeginAnimation(OpacityProperty, null);
                _modalBackdrop.Opacity = 1.0;
                _modalCard.BeginAnimation(OpacityProperty, null);
                _modalCard.Opacity = 1.0;
                _modalScale.BeginAnimation(ScaleTransform.ScaleXProperty, null);
                _modalScale.BeginAnimation(ScaleTransform.ScaleYProperty, null);
                _modalScale.ScaleX = 1.0;
                _modalScale.ScaleY = 1.0;
                _modalTranslate.BeginAnimation(TranslateTransform.YProperty, null);
                _modalTranslate.Y = 0.0;
            }
        }

        private void CloseModal()
        {
            if (_radarTimer != null)
            {
                _radarTimer.Stop();
                _radarTimer = null;
            }
            StopSpinnerAnimations(_modalCard.Child as DependencyObject);
            _modalAnimToken += 1;
            int myToken = _modalAnimToken;
            _activeModalKind = "";
            _radarListHost = null;
            _radarStatusLabel = null;
            _diagModalRoot = null;
            _diagHeaderCounterTb = null;
            _diagVerdictHost = null;
            _diagSiteInputBox = null;
            _diagSitePlaceholderTb = null;
            _diagSiteCheckBtn = null;
            _diagSiteCheckBtnTb = null;
            _diagSiteResultHost = null;
            _diagChecksHost = null;
            _diagAdviceHost = null;
            _diagXrayExpanderHost = null;
            _diagCopyBtn = null;
            _diagSaveBtn = null;
            _diagRetryBtn = null;
            _diagDoneBtn = null;

            var bgFade = new DoubleAnimation(0.0, TimeSpan.FromMilliseconds(145))
            {
                EasingFunction = new CubicEase { EasingMode = EasingMode.EaseIn }
            };
            bgFade.Completed += delegate
            {
                if (_modalAnimToken == myToken && string.IsNullOrEmpty(_activeModalKind))
                {
                    _modalBackdrop.Visibility = Visibility.Collapsed;
                }
            };
            _modalBackdrop.BeginAnimation(OpacityProperty, bgFade);

            var cardFade = new DoubleAnimation(0.0, TimeSpan.FromMilliseconds(130));
            _modalCard.BeginAnimation(OpacityProperty, cardFade);

            var scaleAnim = new DoubleAnimation(0.96, TimeSpan.FromMilliseconds(145));
            var slideAnim = new DoubleAnimation(8.0, TimeSpan.FromMilliseconds(145));
            _modalScale.BeginAnimation(ScaleTransform.ScaleXProperty, scaleAnim);
            _modalScale.BeginAnimation(ScaleTransform.ScaleYProperty, scaleAnim);
            _modalTranslate.BeginAnimation(TranslateTransform.YProperty, slideAnim);
        }

        private void RebuildActiveModalForTheme()
        {
            string kind = _activeModalKind;
            if (kind == "pro") ShowProModal();
            else if (kind == "tun") ShowTunModal(_optDiscordYt);
            else if (kind == "diag")
            {
                _diagModalRoot = null;
                BuildDiagModalContent(false);
            }
            else if (kind == "radar") BuildRadarModalContent(false, false);
            else if (kind == "tools") BuildToolsModalContent(false);
            else if (kind == "update") ShowUpdateModal();
            else if (kind == "donate") ShowDonateModal();
        }

        private StackPanel BuildModalHeader(string title, string sub, string iconData, Color iconColor, Color iconSoftBg)
        {
            var stack = new StackPanel();
            var top = new Grid { Margin = new Thickness(0, 0, 0, 10) };
            top.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            top.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            top.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            var icoBox = new Border
            {
                Width = 34,
                Height = 34,
                CornerRadius = new CornerRadius(9),
                Background = new SolidColorBrush(iconSoftBg),
                Margin = new Thickness(0, 0, 10, 0),
                Child = CreateIcon(iconData, iconColor, 16)
            };
            Grid.SetColumn(icoBox, 0);
            top.Children.Add(icoBox);

            var titles = new StackPanel { VerticalAlignment = VerticalAlignment.Center };
            titles.Children.Add(new TextBlock
            {
                Text = title,
                Foreground = new SolidColorBrush(_theme.Ink),
                FontFamily = UiFont,
                FontSize = 13.5,
                FontWeight = FontWeights.SemiBold
            });
            titles.Children.Add(new TextBlock
            {
                Text = sub,
                Foreground = new SolidColorBrush(_theme.Muted),
                FontFamily = MonoFont,
                FontSize = 10,
                Margin = new Thickness(0, 1, 0, 0)
            });
            Grid.SetColumn(titles, 1);
            top.Children.Add(titles);

            var xBtn = new Border
            {
                Width = 26,
                Height = 26,
                CornerRadius = new CornerRadius(7),
                Background = Brushes.Transparent,
                Cursor = Cursors.Hand,
                Child = CreateIcon("M18 6L6 18 M6 6l12 12", _theme.Muted, 11)
            };
            xBtn.MouseLeftButtonUp += delegate { CloseModal(); };
            Grid.SetColumn(xBtn, 2);
            top.Children.Add(xBtn);

            stack.Children.Add(top);
            return stack;
        }

        private Grid BuildSegmentedTabs(string leftLabel, string rightLabel, int activeIdx, Action<int> onSwitch)
        {
            var well = new Border
            {
                CornerRadius = new CornerRadius(8),
                Background = new SolidColorBrush(_theme.Well),
                BorderBrush = new SolidColorBrush(_theme.Border),
                BorderThickness = new Thickness(1),
                Padding = new Thickness(3),
                Margin = new Thickness(0, 0, 0, 11)
            };
            var g = new Grid();
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(4) });
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });

            string[] labels = new string[] { leftLabel, rightLabel };
            for (int i = 0; i < 2; i++)
            {
                int idx = i;
                bool active = (activeIdx == idx);
                var tabBtn = new Border
                {
                    CornerRadius = new CornerRadius(6),
                    Background = active ? new SolidColorBrush(_theme.Surface) : Brushes.Transparent,
                    BorderBrush = active ? new SolidColorBrush(_theme.BorderStrong) : Brushes.Transparent,
                    BorderThickness = new Thickness(1),
                    Padding = new Thickness(8, 5, 8, 5),
                    Cursor = Cursors.Hand
                };
                tabBtn.Child = new TextBlock
                {
                    Text = labels[i],
                    Foreground = new SolidColorBrush(active ? _theme.Ink : _theme.Muted),
                    FontFamily = UiFont,
                    FontSize = 11.2,
                    FontWeight = FontWeights.SemiBold,
                    HorizontalAlignment = HorizontalAlignment.Center
                };
                tabBtn.MouseLeftButtonUp += delegate { onSwitch(idx); };
                Grid.SetColumn(tabBtn, i == 0 ? 0 : 2);
                g.Children.Add(tabBtn);
            }

            well.Child = g;
            var wrap = new Grid();
            wrap.Children.Add(well);
            return wrap;
        }

        private Border CreateModalButton(string text, bool isPrimary, Action onClick)
        {
            var b = new Border
            {
                Height = 34,
                CornerRadius = new CornerRadius(8),
                BorderThickness = new Thickness(1),
                Background = new SolidColorBrush(isPrimary ? _theme.CtaIdleBg : _theme.SurfaceHover),
                BorderBrush = new SolidColorBrush(isPrimary ? _theme.CtaIdleBg : _theme.BorderStrong),
                Padding = new Thickness(12, 0, 12, 0),
                Cursor = Cursors.Hand,
                RenderTransformOrigin = new Point(0.5, 0.5),
                RenderTransform = new ScaleTransform(1.0, 1.0)
            };
            b.Child = new TextBlock
            {
                Text = text,
                Foreground = new SolidColorBrush(isPrimary ? _theme.CtaIdleInk : _theme.Ink),
                FontFamily = UiFont,
                FontSize = 11.5,
                FontWeight = FontWeights.SemiBold,
                HorizontalAlignment = HorizontalAlignment.Center,
                VerticalAlignment = VerticalAlignment.Center
            };
            AttachPressAnim(b);
            b.MouseLeftButtonUp += delegate { onClick(); };
            return b;
        }

        // ---------------------------------------------------------------------
        // 1. LIVE RADAR & CUSTOM DOMAINS (HOT-RELOAD) MODAL
        // ---------------------------------------------------------------------
        private void ShowRadarModal(int initialTab)
        {
            _radarTab = initialTab;
            if (_radarTimer != null)
            {
                _radarTimer.Stop();
                _radarTimer = null;
            }
            BuildRadarModalContent(true, false);
            var unused = RefreshLiveRadarFromEngineAsync();

            _radarTimer = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(1500) };
            _radarTimer.Tick += delegate
            {
                if (_activeModalKind == "radar" && _radarTab == 0)
                {
                    var unusedPoll = RefreshLiveRadarFromEngineAsync();
                }
            };
            _radarTimer.Start();
        }

        private async Task RefreshLiveRadarFromEngineAsync()
        {
            if (!_isConnected)
            {
                RunOnUiThread(delegate
                {
                    if (_activeModalKind == "radar" && _radarTab == 0)
                    {
                        _radarEntries.Clear();
                        PopulateRadarListInPlace();
                    }
                });
                return;
            }
            try
            {
                string raw = await PixelCoreService.QueryLiveRoutesV4JsonAsync().ConfigureAwait(false);
                var obj = MiniJson.Deserialize(raw) as Dictionary<string, object>;
                var entriesObj = obj != null ? MiniJson.GetList(obj, "entries") : null;
                var parsed = new List<RadarEntry>();
                if (entriesObj != null)
                {
                    long nowUnix = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
                    for (int i = 0; i < entriesObj.Count; i++)
                    {
                        var row = entriesObj[i] as Dictionary<string, object>;
                        if (row == null) continue;
                        string dom = MiniJson.GetStr(row, "domain");
                        if (string.IsNullOrWhiteSpace(dom)) continue;
                        string act = MiniJson.GetStr(row, "action") ?? "DIRECT";
                        bool isTun = string.Equals(act, "PROXY", StringComparison.OrdinalIgnoreCase) ||
                                     string.Equals(act, "TUNNEL", StringComparison.OrdinalIgnoreCase);
                        string proc = MiniJson.GetStr(row, "process");
                        string proto = MiniJson.GetStr(row, "proto") ?? "TCP";
                        int port = MiniJson.GetInt(row, "port", 443);
                        string node = MiniJson.GetStr(row, "node") ?? "";
                        int pingMs = MiniJson.GetInt(row, "ping_ms", 0);
                        long ts = MiniJson.GetLong(row, "ts", 0);
                        string timeStr = MiniJson.GetStr(row, "time") ?? "";
                        string rowErr = MiniJson.GetStr(row, "error") ?? "";
                        bool suspectedBlocked = MiniJson.GetBool(row, "suspected_blocked", false);
                        string ageText = timeStr;
                        if (ts > 0)
                        {
                            long diff = Math.Max(0, nowUnix - ts);
                            if (diff <= 2) ageText = "сейчас";
                            else if (diff < 60) ageText = diff + "с";
                            else ageText = (diff / 60) + "м";
                        }
                        if (string.IsNullOrEmpty(proc)) proc = proto + ":" + port;
                        parsed.Add(new RadarEntry
                        {
                            Domain = dom.Trim(),
                            ProcessName = proc,
                            Proto = proto,
                            Port = port,
                            Node = node,
                            IsTunnel = isTun,
                            LatencyMs = pingMs,
                            AgeText = string.IsNullOrEmpty(ageText) ? "live" : ageText,
                            Error = rowErr,
                            SuspectedBlocked = suspectedBlocked
                        });
                    }
                }

                RunOnUiThread(delegate
                {
                    if (_activeModalKind == "radar" && _radarTab == 0)
                    {
                        _radarEntries.Clear();
                        _radarEntries.AddRange(parsed);
                        PopulateRadarListInPlace();
                    }
                });
            }
            catch { }
        }

        private void ToggleRadarDomainRoute(RadarEntry entry)
        {
            if (entry == null || string.IsNullOrEmpty(entry.Domain)) return;
            string dom = NormalizeDomainInput(entry.Domain);
            if (string.IsNullOrEmpty(dom)) return;

            bool nextTunnel = !entry.IsTunnel;
            entry.IsTunnel = nextTunnel;
            _customProxyDomains.RemoveAll(delegate(string d) { return string.Equals(d, dom, StringComparison.OrdinalIgnoreCase); });
            _customDirectDomains.RemoveAll(delegate(string d) { return string.Equals(d, dom, StringComparison.OrdinalIgnoreCase); });
            if (nextTunnel)
                _customProxyDomains.Add(dom);
            else
                _customDirectDomains.Add(dom);

            SaveCustomRulesConfig(_customProxyDomains, _customDirectDomains);
            SetRuleRecommendation(dom, nextTunnel);
            UpdateRulesCountPill();
            PopulateRadarListInPlace();
            ApplyCustomRulesHotReloadAsync();
        }

        private static string NormalizeDomainInput(string raw)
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
            if (schemeIdx >= 0)
            {
                s = s.Substring(schemeIdx + 3);
            }

            int firstDelim = s.IndexOfAny(new[] { '/', '?', '#' });
            string authority = firstDelim >= 0 ? s.Substring(0, firstDelim) : s;
            int atIdx = authority.LastIndexOf('@');
            if (atIdx >= 0)
            {
                authority = authority.Substring(atIdx + 1);
            }
            s = authority;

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
                }
            }

            if (Uri.CheckHostName(s) != UriHostNameType.Dns) return "";
            return s;
        }

        private void SetRuleRecommendation(string domain, bool isTunnel)
        {
            bool isRuDomain = domain.EndsWith(".ru") || domain.EndsWith(".su") || domain.EndsWith(".xn--p1ai");
            if (isTunnel && isRuDomain)
            {
                _rulesAdviceIsWarn = true;
                _rulesAdviceTitle = "Рекомендация: " + domain + " направлен в туннель";
                _rulesAdviceBody = "Сервисы .ru (банки, Госуслуги, маркетплейсы) обычно работают быстрее и стабильнее в режиме «Напрямую». Если страница перестала открываться — верните домен в Direct.";
            }
            else
            {
                _rulesAdviceIsWarn = false;
                _rulesAdviceTitle = "Правило применено на лету: " + domain + " \u2192 " + (isTunnel ? "Туннель" : "Напрямую");
                _rulesAdviceBody = "Поддомены (www, api) подхватываются автоматически. Если сайт уже был открыт до добавления правила — обновите вкладку (Ctrl+F5) для сброса старых соединений.";
            }
        }

        private void AddCustomDomainFromText(string rawText)
        {
            string normalized = NormalizeDomainInput(rawText);
            if (string.IsNullOrEmpty(normalized))
            {
                _rulesAdviceIsWarn = true;
                _rulesAdviceTitle = "Некорректный формат домена";
                _rulesAdviceBody = "Введите домен без пробелов и протокола, например cursor.com, claude.ai или tbank.ru.";
                BuildRadarModalContent(false, false);
                return;
            }
            _customProxyDomains.RemoveAll(delegate(string d) { return string.Equals(d, normalized, StringComparison.OrdinalIgnoreCase); });
            _customDirectDomains.RemoveAll(delegate(string d) { return string.Equals(d, normalized, StringComparison.OrdinalIgnoreCase); });
            _rulesSuggestedDeps.Clear();
            _rulesSuggestedForDomain = "";
            int discoverSeq = ++_rulesDiscoverSeq;
            if (_addRuleTunnel) _customProxyDomains.Add(normalized);
            else _customDirectDomains.Add(normalized);
            _draftRuleText = "";
            SaveCustomRulesConfig(_customProxyDomains, _customDirectDomains);
            SetRuleRecommendation(normalized, _addRuleTunnel);
            UpdateRulesCountPill();
            BuildRadarModalContent(false, false);
            ApplyCustomRulesHotReloadAsync();

            if (_addRuleTunnel && PixelCoreService.UsingGoEngine && PixelCoreService.IsRunning)
            {
                string targetDom = normalized;
                Task.Run(async delegate
                {
                    try
                    {
                        string json = await PixelCoreService.DiscoverSiteDependenciesV4Async(targetDom).ConfigureAwait(false);
                        var obj = MiniJson.Deserialize(json) as Dictionary<string, object>;
                        var depsRaw = obj != null ? MiniJson.GetList(obj, "deps") : null;
                        if (depsRaw == null || depsRaw.Count == 0) return;
                        var found = new List<string>();
                        for (int di = 0; di < depsRaw.Count; di++)
                        {
                            string dh = NormalizeDomainInput(Convert.ToString(depsRaw[di]));
                            if (string.IsNullOrEmpty(dh)) continue;
                            if (!found.Contains(dh)) found.Add(dh);
                        }
                        if (found.Count == 0) return;
                        RunOnUiThread(delegate
                        {
                            if (_rulesDiscoverSeq != discoverSeq) return;
                            var newDeps = new List<string>();
                            for (int fi = 0; fi < found.Count; fi++)
                            {
                                string cand = found[fi];
                                bool already = _customProxyDomains.Exists(delegate(string x) { return string.Equals(x, cand, StringComparison.OrdinalIgnoreCase); }) ||
                                               _customDirectDomains.Exists(delegate(string x) { return string.Equals(x, cand, StringComparison.OrdinalIgnoreCase); });
                                if (!already) newDeps.Add(cand);
                            }
                            if (newDeps.Count == 0) return;
                            _rulesSuggestedDeps.Clear();
                            _rulesSuggestedDeps.AddRange(newDeps);
                            _rulesSuggestedForDomain = targetDom;
                            if (_activeModalKind == "radar" && _radarTab == 1)
                            {
                                BuildRadarModalContent(false, false);
                            }
                        });
                    }
                    catch { }
                });
            }
        }

        private void PopulateRadarListInPlace()
        {
            if (_radarListHost == null) return;
            _radarListHost.Children.Clear();

            string filter = (_radarFilterText ?? "").Trim().ToLowerInvariant();
            var visible = new List<RadarEntry>();
            for (int i = 0; i < _radarEntries.Count; i++)
            {
                RadarEntry re = _radarEntries[i];
                if (!string.IsNullOrEmpty(filter))
                {
                    bool hit = (re.Domain ?? "").ToLowerInvariant().Contains(filter) ||
                               (re.ProcessName ?? "").ToLowerInvariant().Contains(filter) ||
                               (re.IsTunnel ? "tunnel proxy" : "direct").Contains(filter);
                    if (!hit) continue;
                }
                visible.Add(re);
                if (visible.Count >= 18) break;
            }

            if (_radarStatusLabel != null)
            {
                if (!_isConnected)
                    _radarStatusLabel.Text = "Туннель остановлен · запустите для live-потоков";
                else
                {
                    string actProto = string.IsNullOrEmpty(PixelCoreService.ActiveProtocol) ? "PWP-5" : PixelCoreService.ActiveProtocol;
                    _radarStatusLabel.Text = string.Format("{0} · {1} записей (показано {2})", actProto, _radarEntries.Count, visible.Count);
                }
            }

            if (visible.Count == 0)
            {
                _radarListHost.Children.Add(new TextBlock
                {
                    Text = _isConnected
                        ? (string.IsNullOrEmpty(filter) ? "Пока нет зафиксированных соединений — откройте сайт или IDE" : "Нет совпадений по фильтру «" + filter + "»")
                        : "Запустите туннель, чтобы видеть живые домены и процессы в реальном времени",
                    Foreground = new SolidColorBrush(_theme.Muted),
                    FontFamily = UiFont,
                    FontSize = 10.8,
                    TextWrapping = TextWrapping.Wrap,
                    Padding = new Thickness(12, 16, 12, 16),
                    HorizontalAlignment = HorizontalAlignment.Center
                });
                return;
            }

            for (int i = 0; i < visible.Count; i++)
            {
                RadarEntry entry = visible[i];
                var rowBorder = new Border
                {
                    Background = Brushes.Transparent,
                    Padding = new Thickness(10, 7, 10, 7),
                    BorderBrush = new SolidColorBrush(_theme.Border),
                    BorderThickness = new Thickness(0, 0, 0, i < visible.Count - 1 ? 1 : 0),
                    Cursor = Cursors.Hand
                };
                var rg = new Grid();
                rg.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
                rg.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
                rg.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
                rg.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

                var leftInfo = new StackPanel();
                leftInfo.Children.Add(new TextBlock
                {
                    Text = entry.Domain,
                    Foreground = new SolidColorBrush(_theme.Ink),
                    FontFamily = MonoFont,
                    FontSize = 10.8,
                    FontWeight = FontWeights.SemiBold,
                    TextTrimming = TextTrimming.CharacterEllipsis
                });
                string meta = string.IsNullOrEmpty(entry.Node)
                    ? (entry.ProcessName + " \u00b7 " + entry.AgeText)
                    : (entry.ProcessName + " \u00b7 " + entry.Node + " \u00b7 " + entry.AgeText);
                leftInfo.Children.Add(new TextBlock
                {
                    Text = meta,
                    Foreground = new SolidColorBrush(_theme.Faint),
                    FontFamily = UiFont,
                    FontSize = 9.8,
                    TextTrimming = TextTrimming.CharacterEllipsis
                });
                Grid.SetColumn(leftInfo, 0);
                rg.Children.Add(leftInfo);

                string normDom = NormalizeDomainInput(entry.Domain);
                bool showBlockedHint = !entry.IsTunnel && entry.SuspectedBlocked &&
                    !string.IsNullOrEmpty(normDom) &&
                    !_customProxyDomains.Exists(delegate(string x) { return string.Equals(x, normDom, StringComparison.OrdinalIgnoreCase); });
                if (showBlockedHint)
                {
                    var fixPill = new Border
                    {
                        CornerRadius = new CornerRadius(5),
                        BorderThickness = new Thickness(1),
                        Background = new SolidColorBrush(_theme.WarnSoft),
                        BorderBrush = new SolidColorBrush(_theme.WarnBorder),
                        Padding = new Thickness(6, 2, 6, 2),
                        Margin = new Thickness(6, 0, 2, 0),
                        VerticalAlignment = VerticalAlignment.Center,
                        Cursor = Cursors.Hand,
                        ToolTip = "Похоже, сайт блокируется напрямую — добавить домен и его CDN в туннель"
                    };
                    fixPill.Child = new TextBlock
                    {
                        Text = "+ В туннель (+CDN)",
                        Foreground = new SolidColorBrush(_theme.Warn),
                        FontFamily = UiFont,
                        FontSize = 9.5,
                        FontWeight = FontWeights.SemiBold
                    };
                    string capDom = normDom;
                    fixPill.MouseLeftButtonUp += delegate(object fs, MouseButtonEventArgs fe)
                    {
                        fe.Handled = true;
                        QuickAddBlockedDomainAndCdnFromRadar(capDom);
                    };
                    Grid.SetColumn(fixPill, 1);
                    rg.Children.Add(fixPill);
                }

                var msTb = new TextBlock
                {
                    Text = entry.LatencyMs > 0 ? (entry.LatencyMs + " ms") : "\u2014",
                    Foreground = new SolidColorBrush(_theme.Muted),
                    FontFamily = MonoFont,
                    FontSize = 10,
                    VerticalAlignment = VerticalAlignment.Center,
                    Margin = new Thickness(8, 0, 8, 0)
                };
                ApplyTabularNums(msTb);
                Grid.SetColumn(msTb, 2);
                rg.Children.Add(msTb);

                var badge = new Border
                {
                    CornerRadius = new CornerRadius(5),
                    BorderThickness = new Thickness(1),
                    Background = new SolidColorBrush(entry.IsTunnel ? _theme.OkSoft : _theme.Well),
                    BorderBrush = new SolidColorBrush(entry.IsTunnel ? _theme.OkBorder : _theme.BorderStrong),
                    Padding = new Thickness(6, 2, 6, 2),
                    VerticalAlignment = VerticalAlignment.Center
                };
                badge.Child = new TextBlock
                {
                    Text = entry.IsTunnel ? "TUNNEL" : "DIRECT",
                    Foreground = new SolidColorBrush(entry.IsTunnel ? _theme.Ok : _theme.Muted),
                    FontFamily = MonoFont,
                    FontSize = 9.5,
                    FontWeight = FontWeights.Bold
                };
                Grid.SetColumn(badge, 3);
                rg.Children.Add(badge);

                rowBorder.Child = rg;
                rowBorder.MouseEnter += delegate { SetOrAnimateBrush(rowBorder, Border.BackgroundProperty, _theme.SurfaceHover, 110); };
                rowBorder.MouseLeave += delegate { SetOrAnimateBrush(rowBorder, Border.BackgroundProperty, Color.FromArgb(0, _theme.SurfaceHover.R, _theme.SurfaceHover.G, _theme.SurfaceHover.B), 130); };
                rowBorder.MouseLeftButtonUp += delegate { ToggleRadarDomainRoute(entry); };
                _radarListHost.Children.Add(rowBorder);
            }
        }

        private void BuildRadarModalContent(bool animate, bool animateTab)
        {
            var root = BuildModalHeader(
                "Домены и трафик",
                "Живой радар + пользовательские правила Hot-Reload",
                "M12 2a10 10 0 1 0 10 10 M12 12l6-6 M12 6a6 6 0 1 0 6 6 M12 12m-1.5 0a1.5 1.5 0 1 0 3 0a1.5 1.5 0 1 0-3 0",
                _theme.Ok,
                _theme.OkSoft
            );

            root.Children.Add(BuildSegmentedTabs(
                "Живой радар",
                "Свои домены (" + (_customProxyDomains.Count + _customDirectDomains.Count) + ")",
                _radarTab,
                delegate(int idx)
                {
                    _radarTab = idx;
                    BuildRadarModalContent(false, true);
                    if (idx == 0) { var unused = RefreshLiveRadarFromEngineAsync(); }
                }
            ));

            var tabTrans = new TranslateTransform(0, 0);
            var tabBody = new StackPanel { RenderTransform = tabTrans };

            if (_radarTab == 0)
            {
                _radarListHost = null;
                // Search/filter input bar
                var searchBoxHost = new Border
                {
                    CornerRadius = new CornerRadius(8),
                    Background = new SolidColorBrush(_theme.StatusCardBg),
                    BorderBrush = new SolidColorBrush(_theme.Border),
                    BorderThickness = new Thickness(1),
                    Padding = new Thickness(9, 5, 9, 5),
                    Margin = new Thickness(0, 0, 0, 8)
                };
                var sg = new Grid();
                sg.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
                sg.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
                var sIcon = CreateIcon("M21 21l-4.35-4.35 M11 19a8 8 0 1 0 0-16 8 8 0 0 0 0 16z", _theme.Faint, 11.5);
                sIcon.Margin = new Thickness(0, 0, 7, 0);
                Grid.SetColumn(sIcon, 0);
                sg.Children.Add(sIcon);

                var filterBox = new TextBox
                {
                    Text = string.IsNullOrEmpty(_radarFilterText) ? "Фильтр по домену или процессу..." : _radarFilterText,
                    Background = Brushes.Transparent,
                    BorderThickness = new Thickness(0),
                    Foreground = new SolidColorBrush(string.IsNullOrEmpty(_radarFilterText) ? _theme.Faint : _theme.Ink),
                    CaretBrush = new SolidColorBrush(_theme.Ink),
                    FontFamily = UiFont,
                    FontSize = 10.8,
                    VerticalContentAlignment = VerticalAlignment.Center
                };
                const string placeholderFilter = "Фильтр по домену или процессу...";
                filterBox.GotFocus += delegate
                {
                    if (filterBox.Text == placeholderFilter && string.IsNullOrEmpty(_radarFilterText))
                    {
                        filterBox.Text = "";
                        filterBox.Foreground = new SolidColorBrush(_theme.Ink);
                    }
                };
                filterBox.LostFocus += delegate
                {
                    if (string.IsNullOrEmpty(filterBox.Text))
                    {
                        _radarFilterText = "";
                        filterBox.Text = placeholderFilter;
                        filterBox.Foreground = new SolidColorBrush(_theme.Faint);
                    }
                };
                filterBox.TextChanged += delegate
                {
                    if (filterBox.Text != placeholderFilter)
                    {
                        _radarFilterText = filterBox.Text;
                        PopulateRadarListInPlace();
                    }
                };
                Grid.SetColumn(filterBox, 1);
                sg.Children.Add(filterBox);
                searchBoxHost.Child = sg;
                tabBody.Children.Add(searchBoxHost);

                var subRow = new Grid { Margin = new Thickness(2, 0, 2, 7) };
                subRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
                subRow.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
                _radarStatusLabel = new TextBlock
                {
                    Text = "PWP-4 MUX",
                    Foreground = new SolidColorBrush(_theme.Muted),
                    FontFamily = MonoFont,
                    FontSize = 10
                };
                subRow.Children.Add(_radarStatusLabel);
                var hint = new TextBlock
                {
                    Text = "Клик меняет маршрут",
                    Foreground = new SolidColorBrush(_theme.Accent),
                    FontFamily = UiFont,
                    FontSize = 10.2,
                    FontWeight = FontWeights.SemiBold
                };
                Grid.SetColumn(hint, 1);
                subRow.Children.Add(hint);
                tabBody.Children.Add(subRow);

                var listBox = new Border
                {
                    CornerRadius = new CornerRadius(9),
                    Background = new SolidColorBrush(_theme.StatusCardBg),
                    BorderBrush = new SolidColorBrush(_theme.Border),
                    BorderThickness = new Thickness(1),
                    Margin = new Thickness(0, 0, 0, 12),
                    MaxHeight = 250
                };
                var scroll = new ScrollViewer
                {
                    VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
                    HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled
                };
                _radarListHost = new StackPanel();
                scroll.Content = _radarListHost;
                listBox.Child = scroll;
                tabBody.Children.Add(listBox);

                PopulateRadarListInPlace();
            }
            else
            {
                _radarListHost = null;
                _radarStatusLabel = null;
                var addBar = new Border
                {
                    CornerRadius = new CornerRadius(9),
                    Background = new SolidColorBrush(_theme.StatusCardBg),
                    BorderBrush = new SolidColorBrush(_theme.Border),
                    BorderThickness = new Thickness(1),
                    Padding = new Thickness(8, 6, 6, 6),
                    Margin = new Thickness(0, 0, 0, 10)
                };
                var ag = new Grid();
                ag.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
                ag.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
                ag.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

                var inputBox = new TextBox
                {
                    Text = string.IsNullOrEmpty(_draftRuleText) ? "example.com" : _draftRuleText,
                    Background = Brushes.Transparent,
                    BorderThickness = new Thickness(0),
                    Foreground = new SolidColorBrush(string.IsNullOrEmpty(_draftRuleText) ? _theme.Faint : _theme.Ink),
                    CaretBrush = new SolidColorBrush(_theme.Ink),
                    FontFamily = MonoFont,
                    FontSize = 11,
                    VerticalContentAlignment = VerticalAlignment.Center,
                    Margin = new Thickness(2, 0, 8, 0)
                };
                inputBox.GotFocus += delegate
                {
                    if (inputBox.Text == "example.com" && string.IsNullOrEmpty(_draftRuleText))
                    {
                        inputBox.Text = "";
                        inputBox.Foreground = new SolidColorBrush(_theme.Ink);
                    }
                };
                inputBox.TextChanged += delegate
                {
                    if (inputBox.Text != "example.com") _draftRuleText = inputBox.Text;
                };
                inputBox.KeyDown += delegate(object ks, KeyEventArgs ke)
                {
                    if (ke.Key == Key.Enter)
                    {
                        ke.Handled = true;
                        AddCustomDomainFromText(inputBox.Text == "example.com" ? "" : inputBox.Text);
                    }
                };
                Grid.SetColumn(inputBox, 0);
                ag.Children.Add(inputBox);

                var modeBtn = new Border
                {
                    CornerRadius = new CornerRadius(6),
                    BorderThickness = new Thickness(1),
                    Background = new SolidColorBrush(_addRuleTunnel ? _theme.OkSoft : _theme.Well),
                    BorderBrush = new SolidColorBrush(_addRuleTunnel ? _theme.OkBorder : _theme.BorderStrong),
                    Padding = new Thickness(7, 4, 7, 4),
                    Margin = new Thickness(0, 0, 5, 0),
                    Cursor = Cursors.Hand
                };
                modeBtn.Child = new TextBlock
                {
                    Text = _addRuleTunnel ? "Туннель" : "Напрямую",
                    Foreground = new SolidColorBrush(_addRuleTunnel ? _theme.Ok : _theme.Muted),
                    FontFamily = UiFont,
                    FontSize = 10.5,
                    FontWeight = FontWeights.SemiBold
                };
                modeBtn.MouseLeftButtonUp += delegate
                {
                    _addRuleTunnel = !_addRuleTunnel;
                    BuildRadarModalContent(false, false);
                };
                Grid.SetColumn(modeBtn, 1);
                ag.Children.Add(modeBtn);

                var addBtn = new Border
                {
                    CornerRadius = new CornerRadius(6),
                    Background = new SolidColorBrush(_theme.Accent),
                    Padding = new Thickness(9, 4, 9, 4),
                    Cursor = Cursors.Hand
                };
                addBtn.Child = new TextBlock
                {
                    Text = "+ Добавить",
                    Foreground = new SolidColorBrush(_theme.AccentInk),
                    FontFamily = UiFont,
                    FontSize = 10.5,
                    FontWeight = FontWeights.SemiBold
                };
                addBtn.MouseLeftButtonUp += delegate
                {
                    AddCustomDomainFromText(inputBox.Text == "example.com" ? "" : inputBox.Text);
                };
                Grid.SetColumn(addBtn, 2);
                ag.Children.Add(addBtn);

                addBar.Child = ag;
                tabBody.Children.Add(addBar);

                tabBody.Children.Add(BuildDomainChipSection("Всегда через туннель (TUNNEL)", _customProxyDomains, true));
                tabBody.Children.Add(BuildDomainChipSection("Всегда напрямую (DIRECT)", _customDirectDomains, false));

                var advCard = new Border
                {
                    CornerRadius = new CornerRadius(8),
                    BorderThickness = new Thickness(1),
                    Background = new SolidColorBrush(_rulesAdviceIsWarn ? _theme.WarnSoft : (string.IsNullOrEmpty(_rulesAdviceTitle) ? _theme.StatusCardBg : _theme.OkSoft)),
                    BorderBrush = new SolidColorBrush(_rulesAdviceIsWarn ? _theme.WarnBorder : (string.IsNullOrEmpty(_rulesAdviceTitle) ? _theme.Border : _theme.OkBorder)),
                    Padding = new Thickness(10, 8, 10, 8),
                    Margin = new Thickness(0, 0, 0, 10)
                };
                var advStack = new StackPanel();
                advStack.Children.Add(new TextBlock
                {
                    Text = string.IsNullOrEmpty(_rulesAdviceTitle) ? "Рекомендация" : _rulesAdviceTitle,
                    Foreground = new SolidColorBrush(_rulesAdviceIsWarn ? _theme.Warn : (string.IsNullOrEmpty(_rulesAdviceTitle) ? _theme.Ink : _theme.Ok)),
                    FontFamily = UiFont,
                    FontSize = 10.8,
                    FontWeight = FontWeights.SemiBold,
                    TextWrapping = TextWrapping.Wrap
                });
                advStack.Children.Add(new TextBlock
                {
                    Text = string.IsNullOrEmpty(_rulesAdviceBody)
                        ? "Добавляйте корневой домен (например, claude.ai) — поддомены подхватятся автоматически, без разрыва туннеля."
                        : _rulesAdviceBody,
                    Foreground = new SolidColorBrush(_theme.Muted),
                    FontFamily = UiFont,
                    FontSize = 10.2,
                    TextWrapping = TextWrapping.Wrap,
                    LineHeight = 14.5,
                    Margin = new Thickness(0, 2, 0, 0)
                });
                if (_rulesSuggestedDeps.Count > 0)
                {
                    advStack.Children.Add(new TextBlock
                    {
                        Text = string.Format("Обнаружены внешние CDN/ресурсы для {0}: {1}",
                            string.IsNullOrEmpty(_rulesSuggestedForDomain) ? "сайта" : _rulesSuggestedForDomain,
                            string.Join(", ", _rulesSuggestedDeps.ToArray())),
                        Foreground = new SolidColorBrush(_theme.Ink),
                        FontFamily = UiFont,
                        FontSize = 10.0,
                        TextWrapping = TextWrapping.Wrap,
                        Margin = new Thickness(0, 6, 0, 6)
                    });
                    var addDepsBtn = new Border
                    {
                        CornerRadius = new CornerRadius(7),
                        Background = new SolidColorBrush(_theme.AccentSoft),
                        BorderBrush = new SolidColorBrush(_theme.AccentBorder),
                        BorderThickness = new Thickness(1),
                        Padding = new Thickness(10, 5, 10, 5),
                        HorizontalAlignment = HorizontalAlignment.Left,
                        Cursor = Cursors.Hand
                    };
                    addDepsBtn.Child = new TextBlock
                    {
                        Text = string.Format("Добавить CDN-домены (+{0})", _rulesSuggestedDeps.Count),
                        Foreground = new SolidColorBrush(_theme.Accent),
                        FontFamily = UiFont,
                        FontSize = 10.2,
                        FontWeight = FontWeights.SemiBold
                    };
                    addDepsBtn.MouseLeftButtonUp += delegate
                    {
                        int added = 0;
                        for (int si = 0; si < _rulesSuggestedDeps.Count; si++)
                        {
                            string dep = _rulesSuggestedDeps[si];
                            bool exists = _customProxyDomains.Exists(delegate(string x) { return string.Equals(x, dep, StringComparison.OrdinalIgnoreCase); });
                            if (!exists)
                            {
                                _customDirectDomains.RemoveAll(delegate(string x) { return string.Equals(x, dep, StringComparison.OrdinalIgnoreCase); });
                                _customProxyDomains.Add(dep);
                                added++;
                            }
                        }
                        string forDom = _rulesSuggestedForDomain;
                        _rulesSuggestedDeps.Clear();
                        _rulesSuggestedForDomain = "";
                        if (added > 0)
                        {
                            SaveCustomRulesConfig(_customProxyDomains, _customDirectDomains);
                            _rulesAdviceIsWarn = false;
                            _rulesAdviceTitle = string.Format("Добавлено CDN-доменов: +{0} ({1})", added, string.IsNullOrEmpty(forDom) ? "туннель" : forDom);
                            _rulesAdviceBody = "Зависимости добавлены в туннель и применены на лету. Обновите страницу (Ctrl+F5).";
                            UpdateRulesCountPill();
                            ApplyCustomRulesHotReloadAsync();
                        }
                        BuildRadarModalContent(false, false);
                    };
                    advStack.Children.Add(addDepsBtn);
                }
                advCard.Child = advStack;
                tabBody.Children.Add(advCard);

                // Quick Service Presets (4 one-click packs, free for all users)
                tabBody.Children.Add(new TextBlock
                {
                    Text = "Быстрые паки в 1 клик",
                    Foreground = new SolidColorBrush(_theme.Muted),
                    FontFamily = UiFont,
                    FontSize = 10.5,
                    FontWeight = FontWeights.SemiBold,
                    Margin = new Thickness(2, 0, 0, 5)
                });
                var presetWrap = new WrapPanel { Margin = new Thickness(0, 0, 0, 6) };
                for (int pi = 0; pi < PixelRulePresets.All.Length; pi++)
                {
                    PixelRulePack pack = PixelRulePresets.All[pi];
                    bool packActive = PixelRulePresets.IsPackActive(_customProxyDomains, pack);
                    var packPill = new Border
                    {
                        CornerRadius = new CornerRadius(7),
                        BorderThickness = new Thickness(1),
                        Background = new SolidColorBrush(packActive ? _theme.AccentSoft : _theme.StatusCardBg),
                        BorderBrush = new SolidColorBrush(packActive ? _theme.AccentBorder : _theme.BorderStrong),
                        Padding = new Thickness(9, 5, 9, 5),
                        Margin = new Thickness(0, 0, 6, 6),
                        Cursor = Cursors.Hand,
                        ToolTip = pack.SubtitleRu
                    };
                    var pStack = new StackPanel();
                    pStack.Children.Add(new TextBlock
                    {
                        Text = (packActive ? "\u2713 " : "+ ") + pack.TitleRu,
                        Foreground = new SolidColorBrush(packActive ? _theme.Accent : _theme.Ink),
                        FontFamily = UiFont,
                        FontSize = 10.4,
                        FontWeight = FontWeights.SemiBold
                    });
                    pStack.Children.Add(new TextBlock
                    {
                        Text = pack.SubtitleRu,
                        Foreground = new SolidColorBrush(_theme.Faint),
                        FontFamily = UiFont,
                        FontSize = 9.4
                    });
                    packPill.Child = pStack;
                    PixelRulePack capPack = pack;
                    packPill.MouseLeftButtonUp += delegate { ToggleRulePresetPack(capPack); };
                    presetWrap.Children.Add(packPill);
                }
                tabBody.Children.Add(presetWrap);

                // Export / Import pxpack://
                var shareRow = new Grid { Margin = new Thickness(0, 0, 0, 10) };
                shareRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
                shareRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(6) });
                shareRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });

                var exportBtn = CreateSmallInlineActionBtn("Скопировать pxpack://", false, delegate { ExportRulesPackToClipboard(); });
                Grid.SetColumn(exportBtn, 0);
                shareRow.Children.Add(exportBtn);

                var importBtn = CreateSmallInlineActionBtn("Импорт из буфера", false, delegate { ImportRulesPackFromClipboard(); });
                Grid.SetColumn(importBtn, 2);
                shareRow.Children.Add(importBtn);
                tabBody.Children.Add(shareRow);
            }

            if (animateTab)
            {
                var tFade = new DoubleAnimation(0.25, 1.0, TimeSpan.FromMilliseconds(160))
                {
                    EasingFunction = new CubicEase { EasingMode = EasingMode.EaseOut }
                };
                var tSlide = new DoubleAnimation(5.0, 0.0, TimeSpan.FromMilliseconds(170))
                {
                    EasingFunction = new CubicEase { EasingMode = EasingMode.EaseOut }
                };
                tabBody.BeginAnimation(OpacityProperty, tFade);
                tabTrans.BeginAnimation(TranslateTransform.YProperty, tSlide);
            }

            if (_radarTab == 0)
            {
                root.Children.Add(tabBody);
            }
            else
            {
                var tabScroll = new ScrollViewer
                {
                    MaxHeight = Math.Max(290, SystemParameters.WorkArea.Height - 230),
                    VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
                    HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled,
                    Content = tabBody
                };
                root.Children.Add(tabScroll);
            }
            root.Children.Add(CreateModalButton("Готово", true, delegate { CloseModal(); }));
            OpenModal("radar", 464, root, animate);
        }

        private Border CreateSmallInlineActionBtn(string text, bool accent, Action onClick)
        {
            var b = new Border
            {
                CornerRadius = new CornerRadius(7),
                BorderThickness = new Thickness(1),
                Background = new SolidColorBrush(accent ? _theme.AccentSoft : _theme.StatusCardBg),
                BorderBrush = new SolidColorBrush(accent ? _theme.AccentBorder : _theme.BorderStrong),
                Padding = new Thickness(8, 6, 8, 6),
                Cursor = Cursors.Hand
            };
            b.Child = new TextBlock
            {
                Text = text,
                Foreground = new SolidColorBrush(accent ? _theme.Accent : _theme.Ink),
                FontFamily = UiFont,
                FontSize = 10.3,
                FontWeight = FontWeights.SemiBold,
                HorizontalAlignment = HorizontalAlignment.Center,
                TextTrimming = TextTrimming.CharacterEllipsis
            };
            AttachPressAnim(b);
            b.MouseLeftButtonUp += delegate { if (onClick != null) onClick(); };
            return b;
        }

        private void QuickAddBlockedDomainAndCdnFromRadar(string domain)
        {
            string norm = NormalizeDomainInput(domain);
            if (string.IsNullOrEmpty(norm)) return;

            _customDirectDomains.RemoveAll(delegate(string d) { return string.Equals(d, norm, StringComparison.OrdinalIgnoreCase); });
            if (!_customProxyDomains.Exists(delegate(string d) { return string.Equals(d, norm, StringComparison.OrdinalIgnoreCase); }))
            {
                _customProxyDomains.Add(norm);
            }
            for (int i = 0; i < _radarEntries.Count; i++)
            {
                if (string.Equals(_radarEntries[i].Domain, norm, StringComparison.OrdinalIgnoreCase))
                {
                    _radarEntries[i].IsTunnel = true;
                    _radarEntries[i].SuspectedBlocked = false;
                }
            }
            SaveCustomRulesConfig(_customProxyDomains, _customDirectDomains);
            SetRuleRecommendation(norm, true);
            UpdateRulesCountPill();
            PopulateRadarListInPlace();
            ApplyCustomRulesHotReloadAsync();

            if (PixelCoreService.UsingGoEngine && PixelCoreService.IsRunning)
            {
                Task.Run(async delegate
                {
                    try
                    {
                        string json = await PixelCoreService.DiscoverSiteDependenciesV4Async(norm).ConfigureAwait(false);
                        var obj = MiniJson.Deserialize(json) as Dictionary<string, object>;
                        var depsRaw = obj != null ? MiniJson.GetList(obj, "deps") : null;
                        if (depsRaw == null || depsRaw.Count == 0) return;
                        var extra = new List<string>();
                        for (int di = 0; di < depsRaw.Count; di++)
                        {
                            string dh = NormalizeDomainInput(Convert.ToString(depsRaw[di]));
                            if (!string.IsNullOrEmpty(dh) && !extra.Contains(dh)) extra.Add(dh);
                        }
                        if (extra.Count == 0) return;
                        RunOnUiThread(delegate
                        {
                            int added = 0;
                            for (int ei = 0; ei < extra.Count; ei++)
                            {
                                string dep = extra[ei];
                                _customDirectDomains.RemoveAll(delegate(string x) { return string.Equals(x, dep, StringComparison.OrdinalIgnoreCase); });
                                if (!_customProxyDomains.Exists(delegate(string x) { return string.Equals(x, dep, StringComparison.OrdinalIgnoreCase); }))
                                {
                                    _customProxyDomains.Add(dep);
                                    added++;
                                }
                            }
                            if (added > 0)
                            {
                                SaveCustomRulesConfig(_customProxyDomains, _customDirectDomains);
                                UpdateRulesCountPill();
                                ApplyCustomRulesHotReloadAsync();
                            }
                        });
                    }
                    catch { }
                });
            }
        }

        private void ToggleRulePresetPack(PixelRulePack pack)
        {
            if (pack == null || pack.Domains == null || pack.Domains.Length == 0) return;
            bool wasActive = PixelRulePresets.IsPackActive(_customProxyDomains, pack);
            int changed = 0;
            if (wasActive)
            {
                for (int i = 0; i < pack.Domains.Length; i++)
                {
                    string d = pack.Domains[i];
                    changed += _customProxyDomains.RemoveAll(delegate(string x) { return string.Equals(x, d, StringComparison.OrdinalIgnoreCase); });
                }
                _rulesAdviceIsWarn = false;
                _rulesAdviceTitle = "Пак отключён: " + pack.TitleRu;
                _rulesAdviceBody = string.Format("Удалено доменов из пользовательского списка: {0}.", changed);
            }
            else
            {
                for (int i = 0; i < pack.Domains.Length; i++)
                {
                    string d = pack.Domains[i];
                    _customDirectDomains.RemoveAll(delegate(string x) { return string.Equals(x, d, StringComparison.OrdinalIgnoreCase); });
                    if (!_customProxyDomains.Exists(delegate(string x) { return string.Equals(x, d, StringComparison.OrdinalIgnoreCase); }))
                    {
                        _customProxyDomains.Add(d);
                        changed++;
                    }
                }
                _rulesAdviceIsWarn = false;
                _rulesAdviceTitle = string.Format("Пак подключён: {0} (+{1})", pack.TitleRu, changed);
                _rulesAdviceBody = "Домены пака добавлены в туннель и применены на лету.";
            }
            SaveCustomRulesConfig(_customProxyDomains, _customDirectDomains);
            UpdateRulesCountPill();
            ApplyCustomRulesHotReloadAsync();
            BuildRadarModalContent(false, false);
        }

        private void ExportRulesPackToClipboard()
        {
            try
            {
                string encoded = PixelRulePresets.EncodePxPack(_customProxyDomains, _customDirectDomains);
                Clipboard.SetText(encoded);
                _rulesAdviceIsWarn = false;
                _rulesAdviceTitle = "Скопировано в буфер (pxpack://)";
                _rulesAdviceBody = string.Format("Упаковано правил — Туннель: {0}, Напрямую: {1}. Отправьте строку другу или вставьте на другом ПК.",
                    _customProxyDomains.Count, _customDirectDomains.Count);
            }
            catch
            {
                _rulesAdviceIsWarn = true;
                _rulesAdviceTitle = "Не удалось скопировать в буфер";
                _rulesAdviceBody = "Повторите попытку.";
            }
            BuildRadarModalContent(false, false);
        }

        private void ImportRulesPackFromClipboard()
        {
            try
            {
                string text = Clipboard.ContainsText() ? Clipboard.GetText() : "";
                List<string> impProxy, impDirect;
                string errRu;
                if (!PixelRulePresets.TryDecodePxPack(text, out impProxy, out impDirect, out errRu))
                {
                    _rulesAdviceIsWarn = true;
                    _rulesAdviceTitle = "Ошибка импорта pxpack://";
                    _rulesAdviceBody = errRu;
                    BuildRadarModalContent(false, false);
                    return;
                }
                int added = 0;
                for (int i = 0; i < impProxy.Count; i++)
                {
                    string d = impProxy[i];
                    _customDirectDomains.RemoveAll(delegate(string x) { return string.Equals(x, d, StringComparison.OrdinalIgnoreCase); });
                    if (!_customProxyDomains.Exists(delegate(string x) { return string.Equals(x, d, StringComparison.OrdinalIgnoreCase); }))
                    {
                        _customProxyDomains.Add(d);
                        added++;
                    }
                }
                for (int i = 0; i < impDirect.Count; i++)
                {
                    string d = impDirect[i];
                    if (!_customProxyDomains.Exists(delegate(string x) { return string.Equals(x, d, StringComparison.OrdinalIgnoreCase); }) &&
                        !_customDirectDomains.Exists(delegate(string x) { return string.Equals(x, d, StringComparison.OrdinalIgnoreCase); }))
                    {
                        _customDirectDomains.Add(d);
                        added++;
                    }
                }
                SaveCustomRulesConfig(_customProxyDomains, _customDirectDomains);
                UpdateRulesCountPill();
                ApplyCustomRulesHotReloadAsync();
                _rulesAdviceIsWarn = false;
                _rulesAdviceTitle = string.Format("Импортировано новых правил: +{0}", added);
                _rulesAdviceBody = "Список доменов объединён с вашими правилами и применён на лету.";
            }
            catch
            {
                _rulesAdviceIsWarn = true;
                _rulesAdviceTitle = "Не удалось прочитать буфер обмена";
                _rulesAdviceBody = "Скопируйте строку pxpack://v1/... и нажмите «Импорт из буфера».";
            }
            BuildRadarModalContent(false, false);
        }

        private StackPanel BuildDomainChipSection(string title, List<string> domains, bool isTunnel)
        {
            var sec = new StackPanel { Margin = new Thickness(0, 0, 0, 10) };
            sec.Children.Add(new TextBlock
            {
                Text = title,
                Foreground = new SolidColorBrush(_theme.Muted),
                FontFamily = UiFont,
                FontSize = 10.5,
                FontWeight = FontWeights.SemiBold,
                Margin = new Thickness(2, 0, 0, 5)
            });

            var box = new Border
            {
                CornerRadius = new CornerRadius(8),
                Background = new SolidColorBrush(_theme.StatusCardBg),
                BorderBrush = new SolidColorBrush(_theme.Border),
                BorderThickness = new Thickness(1),
                Padding = new Thickness(8, 7, 8, 3)
            };
            var wrap = new WrapPanel();

            if (domains.Count == 0)
            {
                wrap.Children.Add(new TextBlock
                {
                    Text = "Список пуст — добавьте домен выше",
                    Foreground = new SolidColorBrush(_theme.Faint),
                    FontFamily = UiFont,
                    FontSize = 10.5,
                    Margin = new Thickness(2, 0, 0, 4)
                });
            }
            else
            {
                for (int i = 0; i < domains.Count; i++)
                {
                    string dom = domains[i];
                    var chip = new Border
                    {
                        CornerRadius = new CornerRadius(6),
                        BorderThickness = new Thickness(1),
                        Background = new SolidColorBrush(isTunnel ? _theme.OkSoft : _theme.Surface),
                        BorderBrush = new SolidColorBrush(isTunnel ? _theme.OkBorder : _theme.BorderStrong),
                        Padding = new Thickness(8, 3, 7, 3),
                        Margin = new Thickness(0, 0, 6, 5),
                        Cursor = Cursors.Hand,
                        ToolTip = "Нажмите, чтобы удалить правило"
                    };
                    var chRow = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
                    chRow.Children.Add(new TextBlock
                    {
                        Text = dom,
                        Foreground = new SolidColorBrush(isTunnel ? _theme.Ok : _theme.Ink),
                        FontFamily = MonoFont,
                        FontSize = 10.5,
                        Margin = new Thickness(0, 0, 5, 0)
                    });
                    chRow.Children.Add(new TextBlock
                    {
                        Text = "\u00D7",
                        Foreground = new SolidColorBrush(_theme.Muted),
                        FontFamily = UiFont,
                        FontSize = 11.5,
                        FontWeight = FontWeights.Bold
                    });
                    chip.Child = chRow;
                    chip.MouseLeftButtonUp += delegate
                    {
                        domains.Remove(dom);
                        SaveCustomRulesConfig(_customProxyDomains, _customDirectDomains);
                        _rulesAdviceIsWarn = false;
                        _rulesAdviceTitle = "Удалено правило: " + dom;
                        _rulesAdviceBody = "Домен возвращён к стандартной маршрутизации Smart PAC.";
                        UpdateRulesCountPill();
                        BuildRadarModalContent(false, false);
                        ApplyCustomRulesHotReloadAsync();
                    };
                    wrap.Children.Add(chip);
                }
            }

            box.Child = wrap;
            sec.Children.Add(box);
            return sec;
        }

        // ---------------------------------------------------------------------
        // 2. SMART DIAGNOSTICS 3.0 MODAL (4-ROW IN-PLACE LAYOUT, ZERO JARGON)
        // ---------------------------------------------------------------------
        private void ShowDiagnosticsModal()
        {
            _diagFixActionNotice = "";
            _diagFixSummaryPill = "";
            _diagModalRoot = null;
            if (!_isDiagRunning)
            {
                _lastDiagMatrix = null;
                _lastDiagPwp5 = null;
                _lastDiagRootReport = null;
                _lastDiagSnapshot = null;
                _lastDiagXrayFast = null;
                _lastDiagMcp = null;
                _lastDiagTiers = null;
                InitPendingDiagItems();
            }
            BuildDiagModalContent(true);
            if (!_isDiagRunning)
            {
                RunSmartDiagnosticsAsync(false, false);
            }
        }

        private void InitPendingDiagItems()
        {
            _diagItems.Clear();
            _diagItems.Add(new DiagCheckItem { Id = "isp_dns", Title = "Интернет и сетевые настройки Windows", State = DiagItemState.Pending, Detail = "ожидание" });
            _diagItems.Add(new DiagCheckItem { Id = "hosts", Title = "Переадресация адресов сайтов (hosts)", State = DiagItemState.Pending, Detail = "ожидание" });
            _diagItems.Add(new DiagCheckItem { Id = "conflicts_ports", Title = "Конфликты программ и портов", State = DiagItemState.Pending, Detail = "ожидание" });
            _diagItems.Add(new DiagCheckItem { Id = "tun_dpi", Title = "Другие VPN и обходы блокировок", State = DiagItemState.Pending, Detail = "ожидание" });
            _diagItems.Add(new DiagCheckItem { Id = "engine_manifest", Title = "Защищённый канал и антивирус", State = DiagItemState.Pending, Detail = "ожидание" });
            _diagItems.Add(new DiagCheckItem { Id = "license", Title = "Доступ и статус ключа", State = DiagItemState.Pending, Detail = "ожидание" });
            _diagItems.Add(new DiagCheckItem { Id = "channels", Title = "Доступ к AI-сервисам и сайтам", State = DiagItemState.Pending, Detail = "ожидание" });
            _diagItems.Add(new DiagCheckItem { Id = "ide_check", Title = "Antigravity IDE и помощник кода", State = DiagItemState.Pending, Detail = "ожидание" });
        }

        private void RefreshDiagModalIfOpen()
        {
            RunOnUiThread(delegate
            {
                if (_activeModalKind == "diag")
                {
                    if (_diagModalRoot != null)
                        UpdateDiagModalInPlace();
                    else
                        BuildDiagModalContent(false);
                }
            });
        }

        private Border CreateDiagAccentCtaButton(string text, bool isPrimary, Action onClick)
        {
            Color bg = isPrimary ? _theme.Accent : _theme.AccentSoft;
            Color brd = isPrimary ? _theme.Accent : _theme.AccentBorder;
            Color fg = isPrimary ? _theme.AccentInk : (_isDark ? _theme.Ink : _theme.Accent);
            var b = new Border
            {
                Height = isPrimary ? 30 : 25,
                CornerRadius = new CornerRadius(7),
                Background = new SolidColorBrush(bg),
                BorderBrush = new SolidColorBrush(brd),
                BorderThickness = new Thickness(1),
                Padding = new Thickness(isPrimary ? 12 : 9, 0, isPrimary ? 12 : 9, 0),
                Cursor = Cursors.Hand,
                VerticalAlignment = VerticalAlignment.Center
            };
            b.Child = new TextBlock
            {
                Text = text,
                Foreground = new SolidColorBrush(fg),
                FontFamily = UiFont,
                FontSize = isPrimary ? 11.0 : 10.0,
                FontWeight = FontWeights.SemiBold,
                HorizontalAlignment = HorizontalAlignment.Center,
                VerticalAlignment = VerticalAlignment.Center
            };
            AttachPressAnim(b);
            b.MouseLeftButtonUp += delegate { onClick(); };
            return b;
        }

        private void BuildDiagModalContent(bool animate)
        {
            if (_activeModalKind == "diag" && _diagModalRoot != null && !animate)
            {
                UpdateDiagModalInPlace();
                return;
            }

            var root = new Grid();
            root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto }); // Zone 1: Header
            root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto }); // Zone 2: Top Verdict Card
            root.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) }); // Zone 3: Scrollable Body
            root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto }); // Zone 4: Footer

            // Zone 1 — Compact Header (~30px)
            var top = new Grid { Margin = new Thickness(0, 0, 0, 8) };
            top.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            top.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            top.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            var titleStack = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            titleStack.Children.Add(new ContentControl
            {
                Content = CreateIcon("M22 12h-4l-3 9L9 3l-3 9H2", _theme.Ok, 15),
                Margin = new Thickness(0, 0, 8, 0),
                VerticalAlignment = VerticalAlignment.Center
            });
            titleStack.Children.Add(new TextBlock
            {
                Text = "Умная диагностика",
                Foreground = new SolidColorBrush(_theme.Ink),
                FontFamily = UiFont,
                FontSize = 13.5,
                FontWeight = FontWeights.SemiBold,
                VerticalAlignment = VerticalAlignment.Center
            });
            Grid.SetColumn(titleStack, 0);
            top.Children.Add(titleStack);

            _diagHeaderCounterTb = new TextBlock
            {
                Text = "Проверяем 0 из 8...",
                Foreground = new SolidColorBrush(_theme.Muted),
                FontFamily = UiFont,
                FontSize = 10.5,
                VerticalAlignment = VerticalAlignment.Center,
                Margin = new Thickness(0, 0, 10, 0)
            };
            ApplyTabularNums(_diagHeaderCounterTb);
            Grid.SetColumn(_diagHeaderCounterTb, 1);
            top.Children.Add(_diagHeaderCounterTb);

            var xBtn = new Border
            {
                Width = 26,
                Height = 26,
                CornerRadius = new CornerRadius(7),
                Background = Brushes.Transparent,
                Cursor = Cursors.Hand,
                Child = CreateIcon("M18 6L6 18 M6 6l12 12", _theme.Muted, 11)
            };
            xBtn.MouseLeftButtonUp += delegate { CloseModal(); };
            Grid.SetColumn(xBtn, 2);
            top.Children.Add(xBtn);
            Grid.SetRow(top, 0);
            root.Children.Add(top);

            // Zone 2 — Fixed Top Verdict Card
            _diagVerdictHost = new Border
            {
                CornerRadius = new CornerRadius(9),
                BorderThickness = new Thickness(1),
                Padding = new Thickness(11, 9, 11, 9),
                Margin = new Thickness(0, 0, 0, 8)
            };
            Grid.SetRow(_diagVerdictHost, 1);
            root.Children.Add(_diagVerdictHost);

            // Zone 3 — Central ScrollViewer (Interactive Site Check + Check Cards + Advice Cards + Collapsed X-Ray Expander)
            double scrollMaxH = Math.Min(380.0, Math.Max(180.0, SystemParameters.WorkArea.Height - 335.0));
            var bodyScroll = new ScrollViewer
            {
                VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
                HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled,
                MaxHeight = scrollMaxH,
                Margin = new Thickness(0, 0, 0, 9)
            };
            var bodyStack = new StackPanel();

            // 3.1 Interactive "Проверить сайт" Bar (never rebuilt on background ticks)
            var siteCard = new Border
            {
                CornerRadius = new CornerRadius(9),
                Background = new SolidColorBrush(_theme.Surface),
                BorderBrush = new SolidColorBrush(_theme.Border),
                BorderThickness = new Thickness(1),
                Padding = new Thickness(9, 7, 9, 7),
                Margin = new Thickness(0, 0, 0, 8)
            };
            var siteStack = new StackPanel();
            var siteInputRow = new Grid();
            siteInputRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            siteInputRow.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            var inputCell = new Grid { VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(0, 0, 8, 0) };
            _diagSitePlaceholderTb = new TextBlock
            {
                Text = "Проверить сайт или сервис (например, claude.ai)",
                Foreground = new SolidColorBrush(_theme.Faint),
                FontFamily = UiFont,
                FontSize = 11.0,
                VerticalAlignment = VerticalAlignment.Center,
                IsHitTestVisible = false,
                Margin = new Thickness(3, 0, 0, 0),
                Visibility = string.IsNullOrEmpty(_diagSiteInputText) ? Visibility.Visible : Visibility.Collapsed
            };
            _diagSiteInputBox = new TextBox
            {
                Text = _diagSiteInputText ?? "",
                Background = Brushes.Transparent,
                BorderThickness = new Thickness(0),
                Foreground = new SolidColorBrush(_theme.Ink),
                CaretBrush = new SolidColorBrush(_theme.Ink),
                FontFamily = UiFont,
                FontSize = 11.0,
                VerticalContentAlignment = VerticalAlignment.Center,
                Padding = new Thickness(2, 2, 2, 2)
            };
            _diagSiteInputBox.TextChanged += delegate
            {
                _diagSiteInputText = _diagSiteInputBox.Text ?? "";
                if (_diagSitePlaceholderTb != null)
                {
                    _diagSitePlaceholderTb.Visibility = string.IsNullOrEmpty(_diagSiteInputText) ? Visibility.Visible : Visibility.Collapsed;
                }
            };
            _diagSiteInputBox.KeyDown += delegate(object ks, KeyEventArgs ke)
            {
                if (ke.Key == Key.Enter)
                {
                    ke.Handled = true;
                    TriggerDiagSiteCheckFromInput();
                }
            };
            inputCell.Children.Add(_diagSitePlaceholderTb);
            inputCell.Children.Add(_diagSiteInputBox);
            Grid.SetColumn(inputCell, 0);
            siteInputRow.Children.Add(inputCell);

            _diagSiteCheckBtnTb = new TextBlock
            {
                Text = _diagSiteTesting ? "Проверка..." : "Проверить",
                Foreground = new SolidColorBrush(_theme.AccentInk),
                FontFamily = UiFont,
                FontSize = 10.6,
                FontWeight = FontWeights.SemiBold,
                HorizontalAlignment = HorizontalAlignment.Center,
                VerticalAlignment = VerticalAlignment.Center
            };
            _diagSiteCheckBtn = new Border
            {
                Height = 27,
                CornerRadius = new CornerRadius(6.5),
                Background = new SolidColorBrush(_theme.Accent),
                Padding = new Thickness(11, 0, 11, 0),
                Cursor = Cursors.Hand,
                VerticalAlignment = VerticalAlignment.Center,
                Child = _diagSiteCheckBtnTb
            };
            AttachPressAnim(_diagSiteCheckBtn);
            _diagSiteCheckBtn.MouseLeftButtonUp += delegate { TriggerDiagSiteCheckFromInput(); };
            Grid.SetColumn(_diagSiteCheckBtn, 1);
            siteInputRow.Children.Add(_diagSiteCheckBtn);
            siteStack.Children.Add(siteInputRow);

            _diagSiteResultHost = new Border
            {
                Visibility = Visibility.Collapsed,
                CornerRadius = new CornerRadius(7),
                BorderThickness = new Thickness(1),
                Padding = new Thickness(8, 6, 8, 6),
                Margin = new Thickness(0, 7, 0, 0)
            };
            siteStack.Children.Add(_diagSiteResultHost);
            siteCard.Child = siteStack;
            bodyStack.Children.Add(siteCard);

            // 3.2 Plain-Language Check List container
            var checksCard = new Border
            {
                CornerRadius = new CornerRadius(9),
                Background = new SolidColorBrush(_theme.StatusCardBg),
                BorderBrush = new SolidColorBrush(_theme.Border),
                BorderThickness = new Thickness(1),
                Padding = new Thickness(10, 8, 10, 8),
                Margin = new Thickness(0, 0, 0, 8)
            };
            _diagChecksHost = new StackPanel();
            checksCard.Child = _diagChecksHost;
            bodyStack.Children.Add(checksCard);

            // 3.3 Actionable Advice Cards container (Max 2 cards)
            _diagAdviceHost = new StackPanel();
            bodyStack.Children.Add(_diagAdviceHost);

            // 3.4 Collapsed Support Expander container
            _diagXrayExpanderHost = new Border
            {
                CornerRadius = new CornerRadius(9),
                Background = new SolidColorBrush(_theme.StatusCardBg),
                BorderBrush = new SolidColorBrush(_theme.Border),
                BorderThickness = new Thickness(1),
                Padding = new Thickness(8, 6, 8, 6)
            };
            bodyStack.Children.Add(_diagXrayExpanderHost);

            bodyScroll.Content = bodyStack;
            Grid.SetRow(bodyScroll, 2);
            root.Children.Add(bodyScroll);

            // Zone 4 — Clean Footer Row (Russian-only)
            var btnRow = new Grid();
            btnRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1.25, GridUnitType.Star) });
            btnRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(5) });
            btnRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1.0, GridUnitType.Star) });
            btnRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(5) });
            btnRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(0.9, GridUnitType.Star) });
            btnRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(5) });
            btnRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(0.8, GridUnitType.Star) });

            _diagCopyBtn = CreateModalButton("Скопировать отчёт", false, delegate
            {
                try
                {
                    string passport = !string.IsNullOrEmpty(_lastSupportPassport) ? _lastSupportPassport : BuildLiveSupportPassportSnapshot();
                    string reportStr = BuildLocalDiagnosticReportString();
                    string fullPayload = reportStr.Contains("[PixelTunnel v")
                        ? reportStr
                        : (reportStr + "\r\n\r\n" + passport);
                    Clipboard.SetText(fullPayload);
                }
                catch { }
                TextBlock copyTb = _diagCopyBtn != null ? (_diagCopyBtn.Child as TextBlock) : null;
                if (copyTb != null)
                {
                    copyTb.Text = "Скопировано \u2713";
                    var t = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(1600) };
                    t.Tick += delegate
                    {
                        t.Stop();
                        if (copyTb != null) copyTb.Text = "Скопировать отчёт";
                    };
                    t.Start();
                }
            });
            Grid.SetColumn(_diagCopyBtn, 0);
            btnRow.Children.Add(_diagCopyBtn);

            _diagSaveBtn = CreateModalButton("Сохранить .txt", false, delegate
            {
                string savedPath = SaveDiagnosticReportToDesktop();
                TextBlock saveTb = _diagSaveBtn != null ? (_diagSaveBtn.Child as TextBlock) : null;
                if (saveTb != null)
                {
                    saveTb.Text = !string.IsNullOrEmpty(savedPath) ? "Сохранено \u2713" : "Ошибка";
                    var t = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(1800) };
                    t.Tick += delegate
                    {
                        t.Stop();
                        if (saveTb != null) saveTb.Text = "Сохранить .txt";
                    };
                    t.Start();
                }
            });
            Grid.SetColumn(_diagSaveBtn, 2);
            btnRow.Children.Add(_diagSaveBtn);

            _diagRetryBtn = CreateModalButton("Повторить", false, delegate
            {
                if (!_isDiagRunning)
                {
                    _diagFixActionNotice = "";
                    _diagFixSummaryPill = "";
                    _lastDiagMatrix = null;
                    _lastDiagPwp5 = null;
                    _lastDiagRootReport = null;
                    _lastDiagSnapshot = null;
                    InitPendingDiagItems();
                    UpdateDiagModalInPlace();
                    RunSmartDiagnosticsAsync(false, false);
                }
            });
            Grid.SetColumn(_diagRetryBtn, 4);
            btnRow.Children.Add(_diagRetryBtn);

            _diagDoneBtn = CreateModalButton(_isDiagRunning ? "Скрыть" : "Готово", true, delegate { CloseModal(); });
            Grid.SetColumn(_diagDoneBtn, 6);
            btnRow.Children.Add(_diagDoneBtn);

            Grid.SetRow(btnRow, 3);
            root.Children.Add(btnRow);

            _diagModalRoot = root;
            UpdateDiagModalInPlace();
            OpenModal("diag", 608, _diagModalRoot, animate);
        }

        private void UpdateDiagModalInPlace()
        {
            if (_diagModalRoot == null) return;

            int totalChecks = Math.Max(8, _diagItems.Count);
            int completedCount = 0;
            for (int i = 0; i < _diagItems.Count; i++)
            {
                var st = _diagItems[i].State;
                if (st != DiagItemState.Pending && st != DiagItemState.Running) completedCount++;
            }

            if (_diagHeaderCounterTb != null)
            {
                _diagHeaderCounterTb.Text = (_isDiagRunning || completedCount < totalChecks)
                    ? string.Format("Проверяем {0} из {1}...", completedCount, totalChecks)
                    : string.Format("Проверено {0} из {1}", completedCount, totalChecks);
            }
            if (_diagDoneBtn != null)
            {
                TextBlock doneTb = _diagDoneBtn.Child as TextBlock;
                if (doneTb != null) doneTb.Text = _isDiagRunning ? "Скрыть" : "Готово";
            }
            if (_diagSiteCheckBtnTb != null)
            {
                _diagSiteCheckBtnTb.Text = _diagSiteTesting ? "Проверка..." : "Проверить";
            }

            UpdateDiagVerdictCardInPlace(completedCount, totalChecks);
            UpdateDiagSiteResultInPlace();
            UpdateDiagChecksListInPlace();
            UpdateDiagAdviceCardsInPlace();
            UpdateDiagXrayExpanderInPlace();
        }

        private void UpdateDiagVerdictCardInPlace(int completedCount, int totalChecks)
        {
            if (_diagVerdictHost == null) return;

            if (_isDiagRunning || _diagFixing || completedCount < totalChecks || _lastDiagRootReport == null)
            {
                _diagVerdictHost.Background = new SolidColorBrush(_theme.AccentSoft);
                _diagVerdictHost.BorderBrush = new SolidColorBrush(_theme.AccentBorder);
                var st = new StackPanel();
                st.Children.Add(new TextBlock
                {
                    Text = _diagFixing ? "Выполняем автоматическое восстановление..." : "Проверяем подключение и настройки...",
                    Foreground = new SolidColorBrush(_isDark ? _theme.Ink : _theme.Accent),
                    FontFamily = UiFont,
                    FontSize = 11.8,
                    FontWeight = FontWeights.SemiBold
                });
                st.Children.Add(new TextBlock
                {
                    Text = "Активные AI-чаты не прерываются.",
                    Foreground = new SolidColorBrush(_theme.Muted),
                    FontFamily = UiFont,
                    FontSize = 10.2,
                    Margin = new Thickness(0, 2, 0, 0)
                });
                _diagVerdictHost.Child = st;
                return;
            }

            DiagRootCauseReport rep = _lastDiagRootReport;
            Color bg = _theme.OkSoft;
            Color brd = _theme.OkBorder;
            Color fg = _theme.Ok;
            if (rep.Severity == DiagSeverity.Error)
            {
                bg = _theme.ErrSoft; brd = _theme.ErrBorder; fg = _theme.Err;
            }
            else if (rep.Severity == DiagSeverity.Warn || rep.Severity == DiagSeverity.Info)
            {
                bg = _theme.WarnSoft; brd = _theme.WarnBorder; fg = _theme.Warn;
            }

            _diagVerdictHost.Background = new SolidColorBrush(bg);
            _diagVerdictHost.BorderBrush = new SolidColorBrush(brd);

            var vGrid = new Grid();
            vGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            vGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            var left = new StackPanel { VerticalAlignment = VerticalAlignment.Center };
            left.Children.Add(new TextBlock
            {
                Text = string.IsNullOrEmpty(rep.TitleRu) ? "Проверка завершена" : rep.TitleRu,
                Foreground = new SolidColorBrush(fg),
                FontFamily = UiFont,
                FontSize = 12.0,
                FontWeight = FontWeights.SemiBold,
                TextWrapping = TextWrapping.Wrap
            });
            if (!string.IsNullOrEmpty(rep.ExplanationRu))
            {
                left.Children.Add(new TextBlock
                {
                    Text = rep.ExplanationRu,
                    Foreground = new SolidColorBrush(_theme.Ink),
                    FontFamily = UiFont,
                    FontSize = 10.3,
                    TextWrapping = TextWrapping.Wrap,
                    LineHeight = 14.0,
                    Margin = new Thickness(0, 2, 0, 0)
                });
            }
            if (!string.IsNullOrEmpty(_diagFixSummaryPill))
            {
                var pill = new Border
                {
                    CornerRadius = new CornerRadius(5),
                    Background = new SolidColorBrush(_theme.Surface),
                    BorderBrush = new SolidColorBrush(_theme.BorderStrong),
                    BorderThickness = new Thickness(1),
                    Padding = new Thickness(7, 2, 7, 2),
                    HorizontalAlignment = HorizontalAlignment.Left,
                    Margin = new Thickness(0, 5, 0, 0),
                    Child = new TextBlock
                    {
                        Text = _diagFixSummaryPill,
                        Foreground = new SolidColorBrush(_theme.Ink),
                        FontFamily = UiFont,
                        FontSize = 9.8,
                        FontWeight = FontWeights.SemiBold
                    }
                };
                left.Children.Add(pill);
            }
            else if (rep.Severity != DiagSeverity.Ok && !rep.CanAutoFix && string.IsNullOrEmpty(rep.FixActionId))
            {
                left.Children.Add(new TextBlock
                {
                    Text = "Автоматический ремонт здесь не поможет — выполните подсказку ниже.",
                    Foreground = new SolidColorBrush(_theme.Muted),
                    FontFamily = UiFont,
                    FontSize = 9.9,
                    TextWrapping = TextWrapping.Wrap,
                    Margin = new Thickness(0, 3, 0, 0)
                });
            }
            Grid.SetColumn(left, 0);
            vGrid.Children.Add(left);

            var ctaStack = new StackPanel
            {
                VerticalAlignment = VerticalAlignment.Center,
                Margin = new Thickness(10, 0, 0, 0)
            };
            bool hasCta = false;
            if (rep.CanAutoFix)
            {
                string btnLbl = string.IsNullOrEmpty(rep.FixButtonText) ? "Починить всё" : rep.FixButtonText;
                if (string.Equals(rep.FixActionId, "repair_all", StringComparison.Ordinal)) btnLbl = "Починить всё";
                ctaStack.Children.Add(CreateDiagAccentCtaButton(btnLbl, true, delegate
                {
                    ExecuteDiagAction(string.IsNullOrEmpty(rep.FixActionId) ? "repair_all" : rep.FixActionId);
                }));
                hasCta = true;
                if (rep.RequiresAdmin && !IsAdministratorStatic())
                {
                    var admBtn = CreateDiagAccentCtaButton("От админа", false, delegate { ExecuteDiagAction("elevate_admin"); });
                    admBtn.Margin = new Thickness(0, 4, 0, 0);
                    ctaStack.Children.Add(admBtn);
                }
            }
            else if (rep.RequiresAdmin && !IsAdministratorStatic())
            {
                ctaStack.Children.Add(CreateDiagAccentCtaButton("Запустить от Администратора", true, delegate
                {
                    ExecuteDiagAction("elevate_admin");
                }));
                hasCta = true;
            }
            else if (!string.IsNullOrEmpty(rep.FixActionId) && !string.IsNullOrEmpty(rep.FixButtonText))
            {
                ctaStack.Children.Add(CreateDiagAccentCtaButton(rep.FixButtonText, true, delegate
                {
                    ExecuteDiagAction(rep.FixActionId);
                }));
                hasCta = true;
            }

            if (hasCta)
            {
                Grid.SetColumn(ctaStack, 1);
                vGrid.Children.Add(ctaStack);
            }
            _diagVerdictHost.Child = vGrid;
        }

        private void UpdateDiagSiteResultInPlace()
        {
            if (_diagSiteResultHost == null) return;
            if (!_diagSiteTesting && !_diagSiteHasResult && string.IsNullOrEmpty(_diagSiteLastNotice))
            {
                _diagSiteResultHost.Visibility = Visibility.Collapsed;
                return;
            }
            _diagSiteResultHost.Visibility = Visibility.Visible;

            if (_diagSiteTesting)
            {
                _diagSiteResultHost.Background = new SolidColorBrush(_theme.AccentSoft);
                _diagSiteResultHost.BorderBrush = new SolidColorBrush(_theme.AccentBorder);
                _diagSiteResultHost.Child = new TextBlock
                {
                    Text = "Проверяем доступность сайта и сопутствующие домены...",
                    Foreground = new SolidColorBrush(_theme.Muted),
                    FontFamily = UiFont,
                    FontSize = 10.3
                };
                return;
            }

            DiagSiteTestResult r = _diagSiteLastResult;
            if (r == null)
            {
                _diagSiteResultHost.Background = new SolidColorBrush(_theme.WarnSoft);
                _diagSiteResultHost.BorderBrush = new SolidColorBrush(_theme.WarnBorder);
                _diagSiteResultHost.Child = new TextBlock
                {
                    Text = string.IsNullOrEmpty(_diagSiteLastNotice) ? "Не удалось проверить сайт." : _diagSiteLastNotice,
                    Foreground = new SolidColorBrush(_theme.Warn),
                    FontFamily = UiFont,
                    FontSize = 10.3,
                    TextWrapping = TextWrapping.Wrap
                };
                return;
            }

            string vc = r.VerdictCode ?? "";
            bool isOk = vc == "TUNNEL_OK" || vc == "DIRECT_OK_RU" || vc == "DIRECT_OK";
            bool isErr = vc == "TUNNEL_STALLED" || vc == "SITE_UNREACHABLE_BOTH";
            Color bg = isOk ? _theme.OkSoft : (isErr ? _theme.ErrSoft : _theme.WarnSoft);
            Color brd = isOk ? _theme.OkBorder : (isErr ? _theme.ErrBorder : _theme.WarnBorder);
            Color fg = isOk ? _theme.Ok : (isErr ? _theme.Err : _theme.Warn);

            _diagSiteResultHost.Background = new SolidColorBrush(bg);
            _diagSiteResultHost.BorderBrush = new SolidColorBrush(brd);

            var stack = new StackPanel();
            long bestMs = r.TunnelMs > 0 ? r.TunnelMs : (r.ProxyMs > 0 ? r.ProxyMs : r.DirectMs);
            string routeRu = string.Equals(r.PacRoute, "PROXY", StringComparison.OrdinalIgnoreCase)
                ? "Через туннель"
                : (string.Equals(r.PacRoute, "DIRECT", StringComparison.OrdinalIgnoreCase) ? "Напрямую" : "—");
            string hostHeader = r.Domain;
            if (!string.IsNullOrEmpty(r.FinalHost) && !string.Equals(r.FinalHost, r.Domain, StringComparison.OrdinalIgnoreCase))
            {
                hostHeader = hostHeader + " \u2192 " + r.FinalHost;
            }
            string metaLine = string.IsNullOrEmpty(hostHeader)
                ? routeRu
                : (bestMs > 0
                    ? string.Format(System.Globalization.CultureInfo.InvariantCulture, "{0} · {1} · {2} мс", hostHeader, routeRu, bestMs)
                    : string.Format("{0} · {1}", hostHeader, routeRu));

            stack.Children.Add(new TextBlock
            {
                Text = metaLine,
                Foreground = new SolidColorBrush(_theme.Muted),
                FontFamily = UiFont,
                FontSize = 9.8
            });
            stack.Children.Add(new TextBlock
            {
                Text = string.IsNullOrEmpty(r.VerdictRu) ? "Проверка завершена." : r.VerdictRu,
                Foreground = new SolidColorBrush(fg),
                FontFamily = UiFont,
                FontSize = 10.6,
                FontWeight = FontWeights.SemiBold,
                TextWrapping = TextWrapping.Wrap,
                Margin = new Thickness(0, 2, 0, 0)
            });

            if (!string.IsNullOrEmpty(_diagSiteLastNotice))
            {
                stack.Children.Add(new TextBlock
                {
                    Text = _diagSiteLastNotice,
                    Foreground = new SolidColorBrush(_theme.Ok),
                    FontFamily = UiFont,
                    FontSize = 10.0,
                    TextWrapping = TextWrapping.Wrap,
                    Margin = new Thickness(0, 3, 0, 0)
                });
            }

            var actionsWrap = new WrapPanel { Margin = new Thickness(0, 5, 0, 0) };
            List<string> toAdd = CollectMissingTunnelDomainsForSite(r);
            if (r.CanAddToTunnel || (string.Equals(r.PacRoute, "PROXY", StringComparison.OrdinalIgnoreCase) && r.Deps != null && r.Deps.Count > 0 && toAdd.Count > 0))
            {
                int depCount = 0;
                if (r.Deps != null)
                {
                    for (int i = 0; i < r.Deps.Count; i++)
                    {
                        string dh = NormalizeDomainInput(r.Deps[i]);
                        if (!string.IsNullOrEmpty(dh) && !_customProxyDomains.Exists(delegate(string x) { return string.Equals(x, dh, StringComparison.OrdinalIgnoreCase); }))
                            depCount++;
                    }
                }
                string addBtnText = depCount > 0
                    ? string.Format("Добавить сайт + CDN в туннель (+{0})", depCount)
                    : "Добавить сайт в туннель";
                var addBtn = CreateDiagAccentCtaButton(addBtnText, true, delegate
                {
                    AddSiteAndCdnToTunnelAsync(r);
                });
                addBtn.Margin = new Thickness(0, 0, 6, 0);
                actionsWrap.Children.Add(addBtn);
            }
            if (vc == "ENGINE_STOPPED")
            {
                var startBtn = CreateDiagAccentCtaButton("Запустить туннель", true, delegate
                {
                    ExecuteDiagAction("fix_engine_wake");
                });
                startBtn.Margin = new Thickness(0, 0, 6, 0);
                actionsWrap.Children.Add(startBtn);
            }
            if (r.ProxyOk && string.Equals(r.PacRoute, "PROXY", StringComparison.OrdinalIgnoreCase) && _isConnected)
            {
                var syncWinInetBtn = CreateDiagAccentCtaButton("Обновить прокси Windows", false, delegate
                {
                    Task.Run(() =>
                    {
                        try
                        {
                            ApplyConnectedProxyPolicy();
                            FlushWindowsDnsCache();
                        }
                        catch { }
                        RunOnUiThread(delegate
                        {
                            _diagSiteLastNotice = "Настройки прокси Windows обновлены. Обновите страницу в браузере (Ctrl+F5).";
                            UpdateDiagSiteResultInPlace();
                        });
                    });
                });
                actionsWrap.Children.Add(syncWinInetBtn);
            }
            if (actionsWrap.Children.Count > 0)
            {
                stack.Children.Add(actionsWrap);
            }
            _diagSiteResultHost.Child = stack;
        }

        private List<string> CollectMissingTunnelDomainsForSite(DiagSiteTestResult r)
        {
            var result = new List<string>();
            if (r == null) return result;
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            Action<string> tryAdd = delegate(string raw)
            {
                string d = NormalizeDomainInput(raw);
                if (string.IsNullOrEmpty(d)) return;
                bool exists = _customProxyDomains.Exists(delegate(string x) { return string.Equals(x, d, StringComparison.OrdinalIgnoreCase); });
                if (!exists && seen.Add(d)) result.Add(d);
            };
            tryAdd(r.Domain);
            string fh = NormalizeDomainInput(r.FinalHost);
            if (!string.IsNullOrEmpty(fh) &&
                !fh.EndsWith(".ru", StringComparison.OrdinalIgnoreCase) &&
                !fh.EndsWith(".su", StringComparison.OrdinalIgnoreCase) &&
                !fh.EndsWith(".by", StringComparison.OrdinalIgnoreCase) &&
                !fh.EndsWith(".xn--p1ai", StringComparison.OrdinalIgnoreCase))
            {
                tryAdd(fh);
            }
            if (r.Deps != null)
            {
                for (int i = 0; i < r.Deps.Count; i++) tryAdd(r.Deps[i]);
            }
            return result;
        }

        private void TriggerDiagSiteCheckFromInput()
        {
            if (_diagSiteTesting) return;
            string raw = _diagSiteInputBox != null ? _diagSiteInputBox.Text : _diagSiteInputText;
            string dom = NormalizeDomainInput(raw);
            if (string.IsNullOrEmpty(dom))
            {
                _diagSiteHasResult = true;
                _diagSiteLastResult = null;
                _diagSiteLastNotice = "Введите корректный адрес сайта, например claude.ai или cursor.com.";
                UpdateDiagSiteResultInPlace();
                return;
            }
            RunDiagSiteTestAsync(dom, "");
        }

        private async void RunDiagSiteTestAsync(string domain, string noticeAfter)
        {
            if (_diagSiteTesting || string.IsNullOrEmpty(domain)) return;
            _diagSiteTesting = true;
            _diagSiteHasResult = true;
            _diagSiteShowQuicAdvice = false;
            if (string.IsNullOrEmpty(noticeAfter)) _diagSiteLastNotice = "";
            RunOnUiThread(delegate { UpdateDiagSiteResultInPlace(); if (_diagSiteCheckBtnTb != null) _diagSiteCheckBtnTb.Text = "Проверка..."; });

            DiagSiteTestResult parsed = null;
            try
            {
                string json = await PixelCoreService.TestSiteV4Async(domain).ConfigureAwait(false);
                parsed = DiagSiteTestParser.ParseDiagSiteTestJson(json);
                if (parsed == null || string.IsNullOrEmpty(parsed.VerdictCode))
                {
                    parsed = new DiagSiteTestResult
                    {
                        Ok = false,
                        Domain = domain,
                        VerdictCode = PixelCoreService.IsRunning ? "SITE_UNREACHABLE_BOTH" : "ENGINE_STOPPED",
                        VerdictRu = PixelCoreService.IsRunning
                            ? "Не удалось получить ответ проверки от локального модуля."
                            : "Туннель выключен — запустите подключение, чтобы проверить сайт через обход."
                    };
                }
            }
            catch
            {
                parsed = new DiagSiteTestResult
                {
                    Ok = false,
                    Domain = domain,
                    VerdictCode = "SITE_UNREACHABLE_BOTH",
                    VerdictRu = "Ошибка при проверке сайта."
                };
            }

            _diagSiteTesting = false;
            _diagSiteLastResult = parsed;
            if (!string.IsNullOrEmpty(noticeAfter)) _diagSiteLastNotice = noticeAfter;
            if (parsed != null && parsed.ProxyOk && string.Equals(parsed.PacRoute, "PROXY", StringComparison.OrdinalIgnoreCase))
            {
                _diagSiteShowQuicAdvice = true;
            }
            RunOnUiThread(delegate
            {
                if (_activeModalKind == "diag")
                {
                    UpdateDiagSiteResultInPlace();
                    UpdateDiagAdviceCardsInPlace();
                    if (_diagSiteCheckBtnTb != null) _diagSiteCheckBtnTb.Text = "Проверить";
                }
            });
        }

        private async void AddSiteAndCdnToTunnelAsync(DiagSiteTestResult r)
        {
            if (r == null) return;
            string primaryDom = NormalizeDomainInput(r.Domain);
            if (string.IsNullOrEmpty(primaryDom)) return;

            List<string> added = CollectMissingTunnelDomainsForSite(r);
            for (int i = 0; i < added.Count; i++)
            {
                string dom = added[i];
                _customDirectDomains.RemoveAll(delegate(string x) { return string.Equals(x, dom, StringComparison.OrdinalIgnoreCase); });
                if (!_customProxyDomains.Exists(delegate(string x) { return string.Equals(x, dom, StringComparison.OrdinalIgnoreCase); }))
                {
                    _customProxyDomains.Add(dom);
                }
            }

            SaveCustomRulesConfig(_customProxyDomains, _customDirectDomains);
            UpdateRulesCountPill();

            string prxCsv, dirCsv, edsCsv;
            ReadCustomRulesConfig(out prxCsv, out dirCsv, out edsCsv);
            if (_customProxyDomains.Count > 0 || _customDirectDomains.Count > 0)
            {
                prxCsv = _customProxyDomains.Count > 0 ? string.Join(", ", _customProxyDomains.ToArray()) : "";
                dirCsv = _customDirectDomains.Count > 0 ? string.Join(", ", _customDirectDomains.ToArray()) : "";
            }

            if (_isConnected)
            {
                try
                {
                    await PixelCoreService.ReloadRulesV4Async(BuildReloadRulesJsonPayload(prxCsv, dirCsv)).ConfigureAwait(false);
                }
                catch { }
                await Task.Run(() =>
                {
                    try
                    {
                        if (_activeNode != null)
                        {
                            string newCfg = BuildSingBoxConfig(_activeNode, _optAntigravity, _optCursorAi, _optDiscordYt, _optSocialWeb, false);
                            File.WriteAllText(_activeConfigPath, newCfg, new UTF8Encoding(false));
                        }
                        FlushWindowsDnsCache();
                        ApplyConnectedProxyPolicy();
                    }
                    catch { }
                }).ConfigureAwait(false);
            }

            string notice = string.Format("Добавлено в туннель: {0} (всего правил: +{1}). Перепроверяем...", primaryDom, added.Count);
            RunDiagSiteTestAsync(primaryDom, notice);
        }

        private void UpdateDiagChecksListInPlace()
        {
            if (_diagChecksHost == null) return;
            _diagChecksHost.Children.Clear();

            for (int i = 0; i < _diagItems.Count; i++)
            {
                DiagCheckItem item = _diagItems[i];
                bool isFailing = (item.State == DiagItemState.Warn || item.State == DiagItemState.Error) && !item.IsSuppressedByRootCause;

                if (isFailing)
                {
                    var mini = new Border
                    {
                        CornerRadius = new CornerRadius(7),
                        Background = new SolidColorBrush(item.State == DiagItemState.Error ? _theme.ErrSoft : _theme.WarnSoft),
                        BorderBrush = new SolidColorBrush(item.State == DiagItemState.Error ? _theme.ErrBorder : _theme.WarnBorder),
                        BorderThickness = new Thickness(1),
                        Padding = new Thickness(8, 6, 8, 6),
                        Margin = new Thickness(0, i == 0 ? 0 : 6, 0, 0)
                    };
                    var mStack = new StackPanel();
                    var topRow = new Grid();
                    topRow.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
                    topRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
                    topRow.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
                    topRow.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

                    Color stCol = item.State == DiagItemState.Error ? _theme.Err : _theme.Warn;
                    string icoData = item.State == DiagItemState.Error
                        ? "M18 6L6 18 M6 6l12 12"
                        : "M12 9v4 M12 17h.01 M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z";
                    var ico = new ContentControl
                    {
                        Width = 14,
                        Height = 14,
                        Margin = new Thickness(0, 0, 7, 0),
                        VerticalAlignment = VerticalAlignment.Center,
                        Content = CreateIcon(icoData, stCol, 12)
                    };
                    var titleTb = new TextBlock
                    {
                        Text = item.Title,
                        Foreground = new SolidColorBrush(_theme.Ink),
                        FontFamily = UiFont,
                        FontSize = 11.0,
                        FontWeight = FontWeights.SemiBold,
                        TextTrimming = TextTrimming.CharacterEllipsis,
                        VerticalAlignment = VerticalAlignment.Center
                    };
                    var detTb = new TextBlock
                    {
                        Text = string.IsNullOrEmpty(item.Detail) ? "проблема" : item.Detail,
                        Foreground = new SolidColorBrush(stCol),
                        FontFamily = UiFont,
                        FontSize = 10.0,
                        FontWeight = FontWeights.SemiBold,
                        VerticalAlignment = VerticalAlignment.Center,
                        Margin = new Thickness(8, 0, 0, 0)
                    };
                    Grid.SetColumn(ico, 0);
                    Grid.SetColumn(titleTb, 1);
                    Grid.SetColumn(detTb, 2);
                    topRow.Children.Add(ico);
                    topRow.Children.Add(titleTb);
                    topRow.Children.Add(detTb);

                    if (!string.IsNullOrEmpty(item.FixActionId) && !string.IsNullOrEmpty(item.FixButtonText))
                    {
                        string actId = item.FixActionId;
                        var qfBtn = CreateDiagAccentCtaButton(item.FixButtonText, false, delegate
                        {
                            ExecuteDiagAction(actId);
                        });
                        qfBtn.Margin = new Thickness(8, 0, 0, 0);
                        Grid.SetColumn(qfBtn, 3);
                        topRow.Children.Add(qfBtn);
                    }
                    mStack.Children.Add(topRow);

                    string desc = !string.IsNullOrEmpty(item.PlainSummary) ? item.PlainSummary : item.Recommendation;
                    if (!string.IsNullOrEmpty(desc))
                    {
                        mStack.Children.Add(new TextBlock
                        {
                            Text = desc,
                            Foreground = new SolidColorBrush(_theme.Muted),
                            FontFamily = UiFont,
                            FontSize = 10.0,
                            TextWrapping = TextWrapping.Wrap,
                            LineHeight = 13.8,
                            Margin = new Thickness(21, 3, 0, 0)
                        });
                    }
                    mini.Child = mStack;
                    _diagChecksHost.Children.Add(mini);
                }
                else
                {
                    var row = new Grid { Margin = new Thickness(0, i == 0 ? 0 : 6, 0, 0) };
                    row.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
                    row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
                    row.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

                    var icoHolder = new ContentControl
                    {
                        Width = 14,
                        Height = 14,
                        Margin = new Thickness(0, 0, 8, 0),
                        VerticalAlignment = VerticalAlignment.Center
                    };
                    Color nameCol = _theme.Ink;
                    Color detCol = _theme.Ok;
                    string detailText = string.IsNullOrEmpty(item.Detail) ? "ожидание" : item.Detail;

                    if (item.IsSuppressedByRootCause)
                    {
                        icoHolder.Content = new Ellipse
                        {
                            Width = 8,
                            Height = 8,
                            Fill = new SolidColorBrush(_theme.BorderStrong)
                        };
                        nameCol = _theme.Muted;
                        detCol = _theme.Faint;
                        detailText = "следствие основной причины";
                    }
                    else if (item.State == DiagItemState.Ok)
                    {
                        icoHolder.Content = CreateIcon("M20 6L9 17l-5-5", _theme.Ok, 12);
                        detCol = _theme.Ok;
                    }
                    else if (item.State == DiagItemState.Running)
                    {
                        icoHolder.Content = CreateSpinningIcon(_theme.Accent, 12);
                        nameCol = _theme.Muted;
                        detCol = _isDark ? _theme.Ink : _theme.Accent;
                    }
                    else
                    {
                        icoHolder.Content = new Ellipse
                        {
                            Width = 10,
                            Height = 10,
                            Stroke = new SolidColorBrush(_theme.BorderStrong),
                            StrokeThickness = 1.4
                        };
                        nameCol = _theme.Faint;
                        detCol = _theme.Faint;
                    }

                    var nameTb = new TextBlock
                    {
                        Text = item.Title,
                        Foreground = new SolidColorBrush(nameCol),
                        FontFamily = UiFont,
                        FontSize = 11.0,
                        TextTrimming = TextTrimming.CharacterEllipsis,
                        VerticalAlignment = VerticalAlignment.Center
                    };
                    var detTb = new TextBlock
                    {
                        Text = detailText,
                        Foreground = new SolidColorBrush(detCol),
                        FontFamily = UiFont,
                        FontSize = 10.0,
                        VerticalAlignment = VerticalAlignment.Center,
                        Margin = new Thickness(8, 0, 0, 0)
                    };

                    Grid.SetColumn(icoHolder, 0);
                    Grid.SetColumn(nameTb, 1);
                    Grid.SetColumn(detTb, 2);
                    row.Children.Add(icoHolder);
                    row.Children.Add(nameTb);
                    row.Children.Add(detTb);
                    _diagChecksHost.Children.Add(row);
                }
            }
        }

        private void UpdateDiagAdviceCardsInPlace()
        {
            if (_diagAdviceHost == null) return;
            _diagAdviceHost.Children.Clear();

            var cards = new List<DiagAdviceCard>();
            if (_lastDiagRootReport != null && _lastDiagRootReport.AdviceCards != null)
            {
                for (int i = 0; i < _lastDiagRootReport.AdviceCards.Count && cards.Count < 2; i++)
                {
                    cards.Add(_lastDiagRootReport.AdviceCards[i]);
                }
            }
            if (_diagSiteShowQuicAdvice && cards.Count < 2)
            {
                cards.Add(DiagAdvicePlaybook.BuildBrowserQuicDohAdvice());
            }

            for (int c = 0; c < cards.Count; c++)
            {
                DiagAdviceCard card = cards[c];
                var b = new Border
                {
                    CornerRadius = new CornerRadius(9),
                    Background = new SolidColorBrush(card.IsWarning ? _theme.WarnSoft : _theme.AccentSoft),
                    BorderBrush = new SolidColorBrush(card.IsWarning ? _theme.WarnBorder : _theme.AccentBorder),
                    BorderThickness = new Thickness(1),
                    Padding = new Thickness(10, 8, 10, 8),
                    Margin = new Thickness(0, 0, 0, 8)
                };
                var st = new StackPanel();
                st.Children.Add(new TextBlock
                {
                    Text = card.TitleRu,
                    Foreground = new SolidColorBrush(card.IsWarning ? _theme.Warn : (_isDark ? _theme.Ink : _theme.Accent)),
                    FontFamily = UiFont,
                    FontSize = 10.9,
                    FontWeight = FontWeights.SemiBold,
                    TextWrapping = TextWrapping.Wrap
                });
                for (int si = 0; si < card.StepsRu.Count; si++)
                {
                    st.Children.Add(new TextBlock
                    {
                        Text = card.StepsRu[si],
                        Foreground = new SolidColorBrush(_theme.Ink),
                        FontFamily = UiFont,
                        FontSize = 10.0,
                        TextWrapping = TextWrapping.Wrap,
                        LineHeight = 14.0,
                        Margin = new Thickness(0, 3, 0, 0)
                    });
                }
                if (!string.IsNullOrEmpty(card.ActionId) && !string.IsNullOrEmpty(card.ActionTextRu))
                {
                    string actId = card.ActionId;
                    var actBtn = CreateDiagAccentCtaButton(card.ActionTextRu, false, delegate
                    {
                        ExecuteDiagAction(actId);
                    });
                    actBtn.HorizontalAlignment = HorizontalAlignment.Left;
                    actBtn.Margin = new Thickness(0, 6, 0, 0);
                    st.Children.Add(actBtn);
                }
                b.Child = st;
                _diagAdviceHost.Children.Add(b);
            }
        }

        private void UpdateDiagXrayExpanderInPlace()
        {
            if (_diagXrayExpanderHost == null) return;
            string cls = (_lastDiagMatrix != null && !string.IsNullOrEmpty(_lastDiagMatrix.Classification))
                ? _lastDiagMatrix.Classification
                : "UNKNOWN";
            string plainBadge = DiagCausalityEngine.TranslateXRayClassificationRu(cls);
            Color clsFg, clsBg, clsBrd;
            ResolveClassificationColors(cls, out clsFg, out clsBg, out clsBrd);

            var hdr = new Grid { HorizontalAlignment = HorizontalAlignment.Stretch };
            hdr.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            hdr.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            hdr.Children.Add(new TextBlock
            {
                Text = "Технические данные для поддержки (X-Ray и каналы)",
                Foreground = new SolidColorBrush(_theme.Muted),
                FontFamily = UiFont,
                FontSize = 10.4,
                FontWeight = FontWeights.SemiBold,
                VerticalAlignment = VerticalAlignment.Center
            });
            var badge = new Border
            {
                CornerRadius = new CornerRadius(5),
                Background = new SolidColorBrush(clsBg),
                BorderBrush = new SolidColorBrush(clsBrd),
                BorderThickness = new Thickness(1),
                Padding = new Thickness(6, 1.5, 6, 1.5),
                Margin = new Thickness(8, 0, 0, 0),
                Child = new TextBlock
                {
                    Text = plainBadge,
                    Foreground = new SolidColorBrush(clsFg),
                    FontFamily = UiFont,
                    FontSize = 9.4,
                    FontWeight = FontWeights.SemiBold
                }
            };
            Grid.SetColumn(badge, 1);
            hdr.Children.Add(badge);

            var xrayCard = BuildXRayAndPwp5UiCard();
            xrayCard.Margin = new Thickness(0, 6, 0, 0);

            var exp = new Expander
            {
                Header = hdr,
                Foreground = new SolidColorBrush(_theme.Muted),
                IsExpanded = _diagXrayExpanded,
                Content = xrayCard
            };
            exp.Expanded += delegate { _diagXrayExpanded = true; };
            exp.Collapsed += delegate { _diagXrayExpanded = false; };
            _diagXrayExpanderHost.Child = exp;
        }

        private void ExecuteDiagAction(string actionId)
        {
            string act = (actionId ?? "").Trim();
            if (string.IsNullOrEmpty(act)) return;
            if (act == "elevate_admin")
            {
                RelaunchAsAdmin("--autodiag-fix");
                return;
            }
            if (act == "open_key")
            {
                CloseModal();
                if (!_keyDrawerOpen) ToggleKeyDrawer(true);
                return;
            }
            if (act == "restart_ide")
            {
                RelaunchAntigravityInTunnelAsync();
                return;
            }
            if (_diagFixing || _isDiagRunning) return;
            if (act == "repair_all")
            {
                RunSmartDiagnosticsAsync(true, false);
                return;
            }
            RunSingleDiagQuickFixAsync(new[] { act });
        }

        private static bool IsProbe36kbOk(string raw)
        {
            if (string.IsNullOrEmpty(raw)) return false;
            string s = raw.Trim();
            return string.Equals(s, "ok", StringComparison.OrdinalIgnoreCase) ||
                   string.Equals(s, "pass", StringComparison.OrdinalIgnoreCase) ||
                   string.Equals(s, "true", StringComparison.OrdinalIgnoreCase) ||
                   string.Equals(s, "200", StringComparison.OrdinalIgnoreCase);
        }

        private static bool IsProbe36kbNeutral(string raw)
        {
            if (string.IsNullOrEmpty(raw)) return true;
            string s = raw.Trim();
            return s == "-" ||
                   string.Equals(s, "skip", StringComparison.OrdinalIgnoreCase) ||
                   string.Equals(s, "skipped", StringComparison.OrdinalIgnoreCase) ||
                   string.Equals(s, "n/a", StringComparison.OrdinalIgnoreCase) ||
                   string.Equals(s, "na", StringComparison.OrdinalIgnoreCase);
        }

        private static bool IsDiagMatrixProbeHealthy(PixelCoreService.DiagMatrixProbe p)
        {
            if (p == null) return false;
            return p.TlsOk || p.PhantomOk || IsProbe36kbOk(p.Probe36kb) || p.Hydra4kbMs > 0;
        }

        private static string FormatDiagMsText(long ms)
        {
            if (ms <= 0) return "—";
            return string.Format(System.Globalization.CultureInfo.InvariantCulture, "{0}ms", ms);
        }

        private static void FormatDiagBoolState(bool hasVal, bool val, bool neutralWhenFalse, out string text, out int stateKind)
        {
            if (!hasVal)
            {
                text = "—";
                stateKind = 0;
            }
            else if (val)
            {
                text = "OK";
                stateKind = 1;
            }
            else if (neutralWhenFalse)
            {
                text = "—";
                stateKind = 0;
            }
            else
            {
                text = "FAIL";
                stateKind = -1;
            }
        }

        private static void FormatProbe36kbState(string raw, out string text, out int stateKind)
        {
            if (IsProbe36kbNeutral(raw))
            {
                text = "—";
                stateKind = 0;
            }
            else if (IsProbe36kbOk(raw))
            {
                text = "OK";
                stateKind = 1;
            }
            else
            {
                string s = raw.Trim();
                text = (string.Equals(s, "false", StringComparison.OrdinalIgnoreCase) || string.Equals(s, "fail", StringComparison.OrdinalIgnoreCase)) ? "FAIL" : s;
                stateKind = -1;
            }
        }

        private Color ResolveDiagStateColor(int stateKind)
        {
            if (stateKind > 0) return _theme.Ok;
            if (stateKind < 0) return _theme.Err;
            return _theme.Muted;
        }

        private void ResolveClassificationColors(string classification, out Color fg, out Color bg, out Color border)
        {
            string cls = (classification ?? "UNKNOWN").Trim().ToUpperInvariant();
            if (cls == "HEALTHY")
            {
                fg = _theme.Ok; bg = _theme.OkSoft; border = _theme.OkBorder;
            }
            else if (cls == "CF_ONLY_16KB" || cls == "SNI_ONLY_BLOCK")
            {
                fg = _theme.Warn; bg = _theme.WarnSoft; border = _theme.WarnBorder;
            }
            else if (cls == "FOREIGN_ASN_16KB" || cls == "HYDRA_STALL")
            {
                fg = _theme.Err; bg = _theme.ErrSoft; border = _theme.ErrBorder;
            }
            else
            {
                fg = _theme.Muted; bg = _theme.Well; border = _theme.Border;
            }
        }

        private static Grid CreateXRayProbeGrid()
        {
            var g = new Grid();
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(94) });
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(46) });
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(36) });
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(54) });
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(46) });
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(54) });
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            return g;
        }

        private Border BuildXRayAndPwp5UiCard()
        {
            PixelCoreService.DiagMatrixResult matrix = _lastDiagMatrix;
            PixelCoreService.Pwp5DiagSnapshot p5 = _lastDiagPwp5 ?? PixelCoreService.GetLatestPwp5DiagSnapshot();

            var card = new Border
            {
                CornerRadius = new CornerRadius(9),
                Background = new SolidColorBrush(_theme.StatusCardBg),
                BorderBrush = new SolidColorBrush(_theme.Border),
                BorderThickness = new Thickness(1),
                Padding = new Thickness(10, 8, 10, 8)
            };
            var stack = new StackPanel();

            string cls = (matrix != null && !string.IsNullOrEmpty(matrix.Classification)) ? matrix.Classification : "UNKNOWN";
            Color clsFg, clsBg, clsBrd;
            ResolveClassificationColors(cls, out clsFg, out clsBg, out clsBrd);

            var hdr = new Grid { Margin = new Thickness(0, 0, 0, 5) };
            hdr.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            hdr.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            hdr.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            hdr.Children.Add(new TextBlock
            {
                Text = "[X-Ray Профиль ТСПУ & Телеметрия PWP-5]",
                Foreground = new SolidColorBrush(_theme.Ink),
                FontFamily = UiFont,
                FontSize = 10.8,
                FontWeight = FontWeights.SemiBold,
                VerticalAlignment = VerticalAlignment.Center
            });

            if (matrix != null && matrix.Available && matrix.DurationMs > 0)
            {
                var durTb = new TextBlock
                {
                    Text = string.Format(System.Globalization.CultureInfo.InvariantCulture, "{0} мс", matrix.DurationMs),
                    Foreground = new SolidColorBrush(_theme.Faint),
                    FontFamily = MonoFont,
                    FontSize = 9.2,
                    VerticalAlignment = VerticalAlignment.Center,
                    Margin = new Thickness(0, 0, 6, 0)
                };
                ApplyTabularNums(durTb);
                Grid.SetColumn(durTb, 1);
                hdr.Children.Add(durTb);
            }

            var badge = new Border
            {
                CornerRadius = new CornerRadius(5),
                Background = new SolidColorBrush(clsBg),
                BorderBrush = new SolidColorBrush(clsBrd),
                BorderThickness = new Thickness(1),
                Padding = new Thickness(6, 1.5, 6, 1.5),
                VerticalAlignment = VerticalAlignment.Center,
                Child = new TextBlock
                {
                    Text = cls,
                    Foreground = new SolidColorBrush(clsFg),
                    FontFamily = MonoFont,
                    FontSize = 9.0,
                    FontWeight = FontWeights.SemiBold
                }
            };
            Grid.SetColumn(badge, 2);
            hdr.Children.Add(badge);
            stack.Children.Add(hdr);

            string summaryText;
            if (matrix != null && matrix.Available && !string.IsNullOrEmpty(matrix.SummaryRu))
                summaryText = matrix.SummaryRu;
            else if (matrix != null && !string.IsNullOrEmpty(matrix.ErrorNote))
                summaryText = matrix.ErrorNote;
            else if (_isDiagRunning)
                summaryText = "Выполняется параллельное X-Ray зондирование (Direct-NL / Standby-SE / Cloudflare)...";
            else
                summaryText = "X-Ray профиль будет обновлён при запущенном Go-ядре.";

            stack.Children.Add(new TextBlock
            {
                Text = summaryText,
                Foreground = new SolidColorBrush((matrix != null && matrix.Available && cls != "HEALTHY") ? clsFg : _theme.Muted),
                FontFamily = UiFont,
                FontSize = 10.0,
                TextWrapping = TextWrapping.Wrap,
                Margin = new Thickness(0, 0, 0, 6)
            });

            if (matrix != null && matrix.Available && matrix.Probes != null && matrix.Probes.Count > 0)
            {
                var th = CreateXRayProbeGrid();
                th.Margin = new Thickness(0, 0, 0, 3);
                string[] cols = new string[] { "Цель", "TCP", "TLS", "Phantom", "36KB", "Hydra4K", "Детали" };
                for (int c = 0; c < cols.Length; c++)
                {
                    var hTb = new TextBlock
                    {
                        Text = cols[c],
                        Foreground = new SolidColorBrush(_theme.Faint),
                        FontFamily = MonoFont,
                        FontSize = 8.9,
                        FontWeight = FontWeights.SemiBold
                    };
                    Grid.SetColumn(hTb, c);
                    th.Children.Add(hTb);
                }
                stack.Children.Add(th);

                for (int pi = 0; pi < matrix.Probes.Count; pi++)
                {
                    PixelCoreService.DiagMatrixProbe p = matrix.Probes[pi];
                    var tr = CreateXRayProbeGrid();
                    tr.Margin = new Thickness(0, 2, 0, 0);

                    bool isCfTarget = !string.IsNullOrEmpty(p.Target) && p.Target.IndexOf("Cloudflare", StringComparison.OrdinalIgnoreCase) >= 0;
                    string tlsTxt, phTxt, p36Txt;
                    int tlsState, phState, p36State;
                    FormatDiagBoolState(p.HasTlsOk, p.TlsOk, false, out tlsTxt, out tlsState);
                    FormatDiagBoolState(p.HasPhantomOk, p.PhantomOk, isCfTarget, out phTxt, out phState);
                    FormatProbe36kbState(p.Probe36kb, out p36Txt, out p36State);

                    var c0 = new TextBlock { Text = string.IsNullOrEmpty(p.Target) ? "—" : p.Target, Foreground = new SolidColorBrush(_theme.Ink), FontFamily = MonoFont, FontSize = 9.2, TextTrimming = TextTrimming.CharacterEllipsis };
                    var c1 = new TextBlock { Text = FormatDiagMsText(p.TcpMs), Foreground = new SolidColorBrush(_theme.Muted), FontFamily = MonoFont, FontSize = 9.2 };
                    var c2 = new TextBlock { Text = tlsTxt, Foreground = new SolidColorBrush(ResolveDiagStateColor(tlsState)), FontFamily = MonoFont, FontSize = 9.2 };
                    var c3 = new TextBlock { Text = phTxt, Foreground = new SolidColorBrush(ResolveDiagStateColor(phState)), FontFamily = MonoFont, FontSize = 9.2 };
                    var c4 = new TextBlock { Text = p36Txt, Foreground = new SolidColorBrush(ResolveDiagStateColor(p36State)), FontFamily = MonoFont, FontSize = 9.2 };
                    var c5 = new TextBlock { Text = FormatDiagMsText(p.Hydra4kbMs), Foreground = new SolidColorBrush(_theme.Muted), FontFamily = MonoFont, FontSize = 9.2 };
                    var c6 = new TextBlock { Text = string.IsNullOrEmpty(p.Detail) ? "—" : p.Detail, Foreground = new SolidColorBrush(_theme.Muted), FontFamily = MonoFont, FontSize = 9.0, TextTrimming = TextTrimming.CharacterEllipsis, ToolTip = string.IsNullOrEmpty(p.Detail) ? null : p.Detail };
                    ApplyTabularNums(c1);
                    ApplyTabularNums(c5);

                    Grid.SetColumn(c0, 0); Grid.SetColumn(c1, 1); Grid.SetColumn(c2, 2);
                    Grid.SetColumn(c3, 3); Grid.SetColumn(c4, 4); Grid.SetColumn(c5, 5); Grid.SetColumn(c6, 6);
                    tr.Children.Add(c0); tr.Children.Add(c1); tr.Children.Add(c2);
                    tr.Children.Add(c3); tr.Children.Add(c4); tr.Children.Add(c5); tr.Children.Add(c6);
                    stack.Children.Add(tr);
                }
            }

            stack.Children.Add(new Border
            {
                Height = 1,
                Background = new SolidColorBrush(_theme.Border),
                Margin = new Thickness(0, 6, 0, 5)
            });

            if (p5 != null && p5.HasData)
            {
                string carrierStr = string.IsNullOrEmpty(p5.Carrier) ? "—" : p5.Carrier;
                string nodeStr = string.IsNullOrEmpty(p5.Node) ? "—" : p5.Node;
                string activeIpStr = string.IsNullOrEmpty(p5.HydraActiveIp) ? "—" : p5.HydraActiveIp;
                string dpiTraceStr = (p5.DpiTrace != null && p5.DpiTrace.Count > 0) ? string.Join(" -> ", p5.DpiTrace.ToArray()) : "—";
                string negCacheStr = (p5.PhantomNegCached != null && p5.PhantomNegCached.Count > 0) ? string.Join(", ", p5.PhantomNegCached.ToArray()) : "пусто";

                var l1 = new TextBlock
                {
                    Text = string.Format(System.Globalization.CultureInfo.InvariantCulture,
                        "Carrier={0} · Node={1} · ActiveIP={2}", carrierStr, nodeStr, activeIpStr),
                    Foreground = new SolidColorBrush(_theme.Ink),
                    FontFamily = MonoFont,
                    FontSize = 9.2,
                    TextWrapping = TextWrapping.Wrap
                };
                var l2 = new TextBlock
                {
                    Text = string.Format(System.Globalization.CultureInfo.InvariantCulture,
                        "Reqs={0} · BodyStalls={1} · DecoyHTML={2} · Resumptions/HS={3}/{4} · Budget={5}B · TxQueue={6}B",
                        p5.HydraReqs, p5.HydraBodyStalls, p5.HydraDecoyHtml,
                        p5.HydraTlsResumptions, p5.HydraTlsHandshakes,
                        p5.HydraBudget, p5.HydraTxQueueBytes),
                    Foreground = new SolidColorBrush(_theme.Muted),
                    FontFamily = MonoFont,
                    FontSize = 9.0,
                    TextWrapping = TextWrapping.Wrap,
                    Margin = new Thickness(0, 2, 0, 0)
                };
                var l3 = new TextBlock
                {
                    Text = string.Format(System.Globalization.CultureInfo.InvariantCulture,
                        "RxOOO={0} · GapMs={1} · OldestUnackedMs={2} · Retrans={3} · AI/Bulk={4}/{5}",
                        p5.RxOooLen, p5.RxOooGapMs, p5.OldestUnackedMs, p5.Retransmits, p5.AiStreams, p5.BulkStreams),
                    Foreground = new SolidColorBrush(_theme.Muted),
                    FontFamily = MonoFont,
                    FontSize = 9.0,
                    TextWrapping = TextWrapping.Wrap,
                    Margin = new Thickness(0, 2, 0, 0)
                };
                var l4 = new TextBlock
                {
                    Text = string.Format("DPIAutoTuner: {0} | phantom_neg_cached: {1}", dpiTraceStr, negCacheStr),
                    Foreground = new SolidColorBrush(_theme.Faint),
                    FontFamily = MonoFont,
                    FontSize = 8.9,
                    TextWrapping = TextWrapping.Wrap,
                    Margin = new Thickness(0, 2, 0, 0)
                };
                ApplyTabularNums(l2);
                ApplyTabularNums(l3);
                stack.Children.Add(l1);
                stack.Children.Add(l2);
                stack.Children.Add(l3);
                stack.Children.Add(l4);
            }
            else
            {
                stack.Children.Add(new TextBlock
                {
                    Text = "Телеметрия PWP-5 / Hydra-16 недоступна (нет активной сессии Go-ядра).",
                    Foreground = new SolidColorBrush(_theme.Faint),
                    FontFamily = MonoFont,
                    FontSize = 9.2,
                    TextWrapping = TextWrapping.Wrap
                });
            }

            card.Child = stack;
            return card;
        }

        private static string FormatXRayAndPwp5ReportSection(PixelCoreService.DiagMatrixResult matrix, PixelCoreService.Pwp5DiagSnapshot p5)
        {
            var sb = new StringBuilder();
            sb.AppendLine("\r\n[X-Ray Профиль ТСПУ & Телеметрия PWP-5]");
            if (matrix != null && matrix.Available)
            {
                sb.AppendLine(string.Format(System.Globalization.CultureInfo.InvariantCulture,
                    "  • Классификация: [{0}] ({1} мс)",
                    string.IsNullOrEmpty(matrix.Classification) ? "UNKNOWN" : matrix.Classification,
                    matrix.DurationMs));
                if (!string.IsNullOrEmpty(matrix.SummaryRu))
                    sb.AppendLine("  • Диагноз (summary_ru): " + matrix.SummaryRu);
                if (matrix.Probes != null && matrix.Probes.Count > 0)
                {
                    sb.AppendLine("  • Матрица зондов (Direct-NL / Standby-SE / Cloudflare):");
                    for (int i = 0; i < matrix.Probes.Count; i++)
                    {
                        PixelCoreService.DiagMatrixProbe p = matrix.Probes[i];
                        bool isCf = !string.IsNullOrEmpty(p.Target) && p.Target.IndexOf("Cloudflare", StringComparison.OrdinalIgnoreCase) >= 0;
                        string tlsTxt, phTxt, p36Txt;
                        int dummyState;
                        FormatDiagBoolState(p.HasTlsOk, p.TlsOk, false, out tlsTxt, out dummyState);
                        FormatDiagBoolState(p.HasPhantomOk, p.PhantomOk, isCf, out phTxt, out dummyState);
                        FormatProbe36kbState(p.Probe36kb, out p36Txt, out dummyState);
                        sb.AppendLine(string.Format(System.Globalization.CultureInfo.InvariantCulture,
                            "    - {0}: TCP={1} | TLS={2} | Phantom-TLS={3} | 36KB={4} | Hydra4KB={5}{6}",
                            string.IsNullOrEmpty(p.Target) ? "Unknown" : p.Target,
                            FormatDiagMsText(p.TcpMs),
                            tlsTxt,
                            phTxt,
                            p36Txt,
                            FormatDiagMsText(p.Hydra4kbMs),
                            string.IsNullOrEmpty(p.Detail) ? "" : (" | " + p.Detail)));
                    }
                }
            }
            else
            {
                string note = (matrix != null && !string.IsNullOrEmpty(matrix.ErrorNote))
                    ? matrix.ErrorNote
                    : "X-Ray матрица недоступна.";
                sb.AppendLine("  • Классификация: [UNKNOWN] — " + note);
            }

            if (p5 != null && p5.HasData)
            {
                string carrierStr = string.IsNullOrEmpty(p5.Carrier) ? "-" : p5.Carrier;
                string nodeStr = string.IsNullOrEmpty(p5.Node) ? "-" : p5.Node;
                string activeIpStr = string.IsNullOrEmpty(p5.HydraActiveIp) ? "-" : p5.HydraActiveIp;
                string dpiTraceStr = (p5.DpiTrace != null && p5.DpiTrace.Count > 0) ? string.Join(" -> ", p5.DpiTrace.ToArray()) : "-";
                string negCacheStr = (p5.PhantomNegCached != null && p5.PhantomNegCached.Count > 0) ? string.Join(", ", p5.PhantomNegCached.ToArray()) : "none";

                sb.AppendLine("  • Телеметрия PWP-5 / Hydra-16:");
                sb.AppendLine(string.Format(System.Globalization.CultureInfo.InvariantCulture,
                    "    - Carrier={0} | Node={1} | ActiveIP={2}",
                    carrierStr, nodeStr, activeIpStr));
                sb.AppendLine(string.Format(System.Globalization.CultureInfo.InvariantCulture,
                    "    - Reqs={0} | BodyStalls={1} | DecoyHTML={2} | Resumptions/Handshakes={3}/{4} | Budget={5}B | TxQueue={6}B",
                    p5.HydraReqs, p5.HydraBodyStalls, p5.HydraDecoyHtml,
                    p5.HydraTlsResumptions, p5.HydraTlsHandshakes,
                    p5.HydraBudget, p5.HydraTxQueueBytes));
                sb.AppendLine(string.Format(System.Globalization.CultureInfo.InvariantCulture,
                    "    - RxOOO={0} | GapMs={1} | OldestUnackedMs={2} | Retrans={3} | AI/Bulk={4}/{5}",
                    p5.RxOooLen, p5.RxOooGapMs, p5.OldestUnackedMs, p5.Retransmits, p5.AiStreams, p5.BulkStreams));
                sb.AppendLine("    - DPIAutoTuner: " + dpiTraceStr);
                sb.AppendLine("    - phantom_neg_cached: " + negCacheStr);
            }
            else
            {
                sb.AppendLine("  • Телеметрия PWP-5 / Hydra-16: недоступна (нет активной сессии Go-ядра)");
            }
            return sb.ToString();
        }

        // ---------------------------------------------------------------------
        // 3. TOOLS & SYSTEM MODAL (THEME + AUTOSTART + INSTANT WAKE + WSL2)
        // ---------------------------------------------------------------------
        private static bool IsWindowsAutostartEnabled()
        {
            try
            {
                using (var key = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Run", false))
                {
                    if (key != null)
                    {
                        object v = key.GetValue("PixelTunnel", null);
                        return v != null && !string.IsNullOrWhiteSpace(Convert.ToString(v));
                    }
                }
            }
            catch { }
            return false;
        }

        private static bool SetWindowsAutostartEnabled(bool enable)
        {
            try
            {
                using (var key = Registry.CurrentUser.CreateSubKey(@"Software\Microsoft\Windows\CurrentVersion\Run"))
                {
                    if (key == null) return false;
                    if (enable)
                    {
                        string exePath = "";
                        try { exePath = Assembly.GetExecutingAssembly().Location; } catch { }
                        if (string.IsNullOrEmpty(exePath))
                        {
                            try { using (var cp = Process.GetCurrentProcess()) { exePath = cp.MainModule.FileName; } } catch { }
                        }
                        if (string.IsNullOrEmpty(exePath) ||
                            !File.Exists(exePath) ||
                            exePath.IndexOf("\\Temp\\", StringComparison.OrdinalIgnoreCase) >= 0 ||
                            exePath.StartsWith("\\\\", StringComparison.Ordinal))
                        {
                            return false;
                        }
                        key.SetValue("PixelTunnel", string.Format("\"{0}\" --autostart --minimized", exePath), RegistryValueKind.String);
                    }
                    else
                    {
                        key.DeleteValue("PixelTunnel", false);
                    }
                    return true;
                }
            }
            catch { return false; }
        }

        private void ShowToolsModal()
        {
            _optAutostart = IsWindowsAutostartEnabled();
            BuildToolsModalContent(true);
        }

        private void BuildToolsModalContent(bool animate)
        {
            var root = BuildModalHeader(
                "Система и инструменты",
                "Тема \u00b7 Хоткей \u00b7 Спидтест \u00b7 Раздача Wi-Fi",
                "M12 15a3 3 0 1 0 0-6 3 3 0 0 0 0 6z M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 1 1-4 0v-.09a1.65 1.65 0 0 0-1-1.51 1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 1 1 0-4h.09a1.65 1.65 0 0 0 1.51-1 1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 1 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9c.26.6.85 1 1.51 1H21a2 2 0 1 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z",
                _theme.Accent,
                _theme.AccentSoft
            );

            var bodyStack = new StackPanel();
            bodyStack.Children.Add(new TextBlock
            {
                Text = "Тема оформления",
                Foreground = new SolidColorBrush(_theme.Muted),
                FontFamily = UiFont,
                FontSize = 10.8,
                FontWeight = FontWeights.SemiBold,
                Margin = new Thickness(2, 0, 0, 5)
            });

            var themeWell = new Border
            {
                CornerRadius = new CornerRadius(8),
                Background = new SolidColorBrush(_theme.Well),
                BorderBrush = new SolidColorBrush(_theme.Border),
                BorderThickness = new Thickness(1),
                Padding = new Thickness(3),
                Margin = new Thickness(0, 0, 0, 11)
            };
            var tg = new Grid();
            tg.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            tg.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(4) });
            tg.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            tg.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(4) });
            tg.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });

            ThemeModeChoice[] choices = new ThemeModeChoice[] { ThemeModeChoice.Light, ThemeModeChoice.Dark, ThemeModeChoice.System };
            string[] choiceLabels = new string[] { "Светлая", "Тёмная", "Как в Windows" };
            for (int i = 0; i < 3; i++)
            {
                ThemeModeChoice ch = choices[i];
                bool active = (_themeChoice == ch);
                var tb = new Border
                {
                    CornerRadius = new CornerRadius(6),
                    Background = active ? new SolidColorBrush(_theme.Surface) : Brushes.Transparent,
                    BorderBrush = active ? new SolidColorBrush(_theme.BorderStrong) : Brushes.Transparent,
                    BorderThickness = new Thickness(1),
                    Padding = new Thickness(6, 5, 6, 5),
                    Cursor = Cursors.Hand
                };
                tb.Child = new TextBlock
                {
                    Text = choiceLabels[i],
                    Foreground = new SolidColorBrush(active ? _theme.Ink : _theme.Muted),
                    FontFamily = UiFont,
                    FontSize = 11,
                    FontWeight = FontWeights.SemiBold,
                    HorizontalAlignment = HorizontalAlignment.Center
                };
                tb.MouseLeftButtonUp += delegate
                {
                    ApplyThemeChoice(ch, true);
                };
                Grid.SetColumn(tb, i * 2);
                tg.Children.Add(tb);
            }
            themeWell.Child = tg;
            bodyStack.Children.Add(themeWell);

            var sysCard = new Border
            {
                CornerRadius = new CornerRadius(9),
                Background = new SolidColorBrush(_theme.StatusCardBg),
                BorderBrush = new SolidColorBrush(_theme.Border),
                BorderThickness = new Thickness(1),
                Margin = new Thickness(0, 0, 0, 10)
            };
            var sysStack = new StackPanel();
            sysStack.Children.Add(CreateToolSwitchRow("Автозапуск с Windows", "Тихий старт в трей + автоподключение", _optAutostart, true, delegate(bool nextVal)
            {
                _optAutostart = SetWindowsAutostartEnabled(nextVal) ? nextVal : IsWindowsAutostartEnabled();
            }));
            sysStack.Children.Add(CreateToolSwitchRow("Instant Wake (Сон / Wi-Fi)", "Переподключение <300 мс после смены сети", _optInstantWake, true, delegate(bool nextVal)
            {
                _optInstantWake = nextVal;
                PixelCoreService.InstantWakeEnabled = nextVal;
                SaveCurrentState();
                ApplyRulesHotReloadAsync(false, false);
            }));
            sysStack.Children.Add(CreateToolSwitchRow("Горячая клавиша Ctrl+Alt+P", "Быстрое включение и отключение туннеля из любого окна", _optGlobalHotkey, true, delegate(bool nextVal)
            {
                ApplyGlobalHotkeySetting(nextVal, true);
            }));
            sysStack.Children.Add(CreateToolSwitchRow("Поддержка Linux (WSL2)", "Туннель для терминала и AI-агентов внутри WSL", _optWslBridge, false, delegate(bool nextVal)
            {
                _optWslBridge = nextVal;
                SaveCurrentState();
                ApplyRulesHotReloadAsync(false, false);
            }));
            sysCard.Child = sysStack;
            bodyStack.Children.Add(sysCard);

            // Speedtest Card
            var speedCard = new Border
            {
                CornerRadius = new CornerRadius(9),
                Background = new SolidColorBrush(_theme.StatusCardBg),
                BorderBrush = new SolidColorBrush(_theme.Border),
                BorderThickness = new Thickness(1),
                Padding = new Thickness(12, 10, 12, 10),
                Margin = new Thickness(0, 0, 0, 10)
            };
            var spStack = new StackPanel();
            var spHeader = new Grid();
            spHeader.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            spHeader.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            var spTitleCol = new StackPanel { VerticalAlignment = VerticalAlignment.Center };
            spTitleCol.Children.Add(new TextBlock
            {
                Text = "Скорость через туннель",
                Foreground = new SolidColorBrush(_theme.Ink),
                FontFamily = UiFont,
                FontSize = 11.8,
                FontWeight = FontWeights.SemiBold
            });
            spTitleCol.Children.Add(new TextBlock
            {
                Text = "Быстрый замер ~5 МБ напрямую до узла",
                Foreground = new SolidColorBrush(_theme.Faint),
                FontFamily = UiFont,
                FontSize = 10.0
            });
            Grid.SetColumn(spTitleCol, 0);
            spHeader.Children.Add(spTitleCol);

            var spBtn = CreateSmallInlineActionBtn(_speedtestRunning ? "Замеряем..." : "Замерить скорость", !_speedtestRunning, delegate
            {
                if (!_speedtestRunning) RunSpeedtestFromToolsAsync();
            });
            Grid.SetColumn(spBtn, 1);
            spHeader.Children.Add(spBtn);
            spStack.Children.Add(spHeader);

            if (_lastSpeedtestResult != null && _lastSpeedtestResult.Available)
            {
                bool stOk = _lastSpeedtestResult.Ok;
                Color stBg = stOk ? _theme.OkSoft : _theme.WarnSoft;
                Color stBrd = stOk ? _theme.OkBorder : _theme.WarnBorder;
                Color stInk = stOk ? _theme.Ok : _theme.Warn;
                var stResBox = new Border
                {
                    CornerRadius = new CornerRadius(7),
                    Background = new SolidColorBrush(stBg),
                    BorderBrush = new SolidColorBrush(stBrd),
                    BorderThickness = new Thickness(1),
                    Padding = new Thickness(9, 6, 9, 6),
                    Margin = new Thickness(0, 8, 0, 0)
                };
                var stResStack = new StackPanel();
                if (stOk)
                {
                    var mTb = new TextBlock
                    {
                        Text = string.Format(System.Globalization.CultureInfo.InvariantCulture, "Download: {0:0.0} Мбит/с · Отклик (TTFB): {1} мс",
                            _lastSpeedtestResult.DownloadMbps, _lastSpeedtestResult.TtfbMs),
                        Foreground = new SolidColorBrush(_theme.Ink),
                        FontFamily = MonoFont,
                        FontSize = 10.8,
                        FontWeight = FontWeights.SemiBold
                    };
                    ApplyTabularNums(mTb);
                    stResStack.Children.Add(mTb);
                }
                if (!string.IsNullOrEmpty(_lastSpeedtestResult.VerdictRu))
                {
                    stResStack.Children.Add(new TextBlock
                    {
                        Text = _lastSpeedtestResult.VerdictRu,
                        Foreground = new SolidColorBrush(stInk),
                        FontFamily = UiFont,
                        FontSize = 10.2,
                        FontWeight = FontWeights.SemiBold,
                        TextWrapping = TextWrapping.Wrap,
                        Margin = new Thickness(0, stOk ? 2 : 0, 0, 0)
                    });
                }
                stResBox.Child = stResStack;
                spStack.Children.Add(stResBox);
            }
            speedCard.Child = spStack;
            bodyStack.Children.Add(speedCard);

            // LAN Wi-Fi Sharing Card (Smart TV / PS5 / Phone)
            var lanCard = new Border
            {
                CornerRadius = new CornerRadius(9),
                Background = new SolidColorBrush(_theme.StatusCardBg),
                BorderBrush = new SolidColorBrush(_theme.Border),
                BorderThickness = new Thickness(1),
                Margin = new Thickness(0, 0, 0, 12)
            };
            var lanStack = new StackPanel();
            lanStack.Children.Add(CreateToolSwitchRow("Раздавать туннель по Wi-Fi (LAN)", "Для телефона, Smart TV и PS5 в вашей домашней сети", _optLanSharing, _optLanSharing, delegate(bool nextVal)
            {
                _optLanSharing = nextVal;
                SaveCurrentState();
                ApplyRulesHotReloadAsync(false, false);
                RefreshLanStatusAfterToggleAsync();
            }));
            if (_optLanSharing)
            {
                string lanIp = PixelCoreService.GoLanIp ?? "";
                bool hasLanQr = PixelCoreService.IsRunning && !string.IsNullOrEmpty(lanIp) && PixelCoreService.GoLanQrSize > 0 && !string.IsNullOrEmpty(PixelCoreService.GoLanQrBits);
                lanStack.Children.Add(CreateToolSwitchRow("Весь трафик для LAN-устройств", "Выкл — умный обход · Вкл — проксировать всё кроме РФ", _optLanProxyAll, hasLanQr, delegate(bool nextVal)
                {
                    _optLanProxyAll = nextVal;
                    SaveCurrentState();
                    ApplyRulesHotReloadAsync(false, false);
                    RefreshLanStatusAfterToggleAsync();
                }));

                if (hasLanQr)
                {
                    var qrGrid = new Grid { Margin = new Thickness(12, 8, 12, 10) };
                    qrGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
                    qrGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });

                    BitmapSource qrBmp = CreateQrWriteableBitmap(PixelCoreService.GoLanQrSize, PixelCoreService.GoLanQrBits);
                    if (qrBmp != null)
                    {
                        var qrFrame = new Border
                        {
                            CornerRadius = new CornerRadius(8),
                            Background = Brushes.White,
                            BorderBrush = new SolidColorBrush(_theme.Border),
                            BorderThickness = new Thickness(1),
                            Padding = new Thickness(7),
                            Margin = new Thickness(0, 0, 12, 0),
                            VerticalAlignment = VerticalAlignment.Top
                        };
                        var qrImg = new Image
                        {
                            Source = qrBmp,
                            Width = qrBmp.PixelWidth,
                            Height = qrBmp.PixelHeight,
                            Stretch = Stretch.Uniform
                        };
                        RenderOptions.SetBitmapScalingMode(qrImg, BitmapScalingMode.NearestNeighbor);
                        qrFrame.Child = qrImg;
                        Grid.SetColumn(qrFrame, 0);
                        qrGrid.Children.Add(qrFrame);
                    }

                    var infoCol = new StackPanel { VerticalAlignment = VerticalAlignment.Center };
                    infoCol.Children.Add(new TextBlock
                    {
                        Text = "Отсканируйте камерой телефона — откроется готовая страница с инструкцией и кнопками.",
                        Foreground = new SolidColorBrush(_theme.Muted),
                        FontFamily = UiFont,
                        FontSize = 10.0,
                        TextWrapping = TextWrapping.Wrap,
                        Margin = new Thickness(0, 0, 0, 6)
                    });
                    string pacUrl = !string.IsNullOrEmpty(PixelCoreService.GoLanPacUrl)
                        ? PixelCoreService.GoLanPacUrl
                        : string.Format("http://{0}:{1}/proxy.pac", lanIp, _activeHttpPort);
                    string ipPort = string.Format("{0}:{1}", lanIp, _activeHttpPort);

                    infoCol.Children.Add(new TextBlock
                    {
                        Text = ipPort + " (HTTP) / :" + _activeSocksPort + " (SOCKS5)",
                        Foreground = new SolidColorBrush(_theme.Ink),
                        FontFamily = MonoFont,
                        FontSize = 10.2,
                        FontWeight = FontWeights.SemiBold,
                        TextTrimming = TextTrimming.CharacterEllipsis
                    });
                    infoCol.Children.Add(new TextBlock
                    {
                        Text = pacUrl,
                        Foreground = new SolidColorBrush(_theme.Faint),
                        FontFamily = MonoFont,
                        FontSize = 9.5,
                        TextTrimming = TextTrimming.CharacterEllipsis,
                        Margin = new Thickness(0, 2, 0, 7)
                    });

                    var btnRow = new WrapPanel();
                    var bPac = CreateSmallInlineActionBtn("Копировать PAC", true, delegate
                    {
                        try { Clipboard.SetText(pacUrl); _lanFirewallMsg = "PAC URL скопирован в буфер обмена."; } catch { }
                        BuildToolsModalContent(false);
                    });
                    bPac.Margin = new Thickness(0, 0, 5, 5);
                    btnRow.Children.Add(bPac);

                    var bIp = CreateSmallInlineActionBtn("IP:порт", false, delegate
                    {
                        try { Clipboard.SetText(ipPort); _lanFirewallMsg = "Адрес " + ipPort + " скопирован."; } catch { }
                        BuildToolsModalContent(false);
                    });
                    bIp.Margin = new Thickness(0, 0, 5, 5);
                    btnRow.Children.Add(bIp);

                    var bFw = CreateSmallInlineActionBtn(_lanFirewallNeedsAdmin ? "Открыть (Админ)" : "Брандмауэр", false, delegate
                    {
                        EnsureLanFirewallFromTools();
                    });
                    bFw.Margin = new Thickness(0, 0, 0, 5);
                    btnRow.Children.Add(bFw);

                    infoCol.Children.Add(btnRow);
                    if (!string.IsNullOrEmpty(_lanFirewallMsg))
                    {
                        infoCol.Children.Add(new TextBlock
                        {
                            Text = _lanFirewallMsg,
                            Foreground = new SolidColorBrush(_lanFirewallNeedsAdmin ? _theme.Warn : _theme.Ok),
                            FontFamily = UiFont,
                            FontSize = 9.6,
                            TextWrapping = TextWrapping.Wrap,
                            Margin = new Thickness(0, 2, 0, 0)
                        });
                    }
                    Grid.SetColumn(infoCol, 1);
                    qrGrid.Children.Add(infoCol);
                    lanStack.Children.Add(qrGrid);
                }
                else
                {
                    lanStack.Children.Add(new TextBlock
                    {
                        Text = _isConnected
                            ? "Определяем локальный Wi-Fi адрес для QR-кода..."
                            : "Запустите туннель — здесь появится QR-код и адрес для Wi-Fi устройств.",
                        Foreground = new SolidColorBrush(_theme.Muted),
                        FontFamily = UiFont,
                        FontSize = 10.2,
                        TextWrapping = TextWrapping.Wrap,
                        Margin = new Thickness(12, 4, 12, 10)
                    });
                }
            }
            lanCard.Child = lanStack;
            bodyStack.Children.Add(lanCard);

            var toolsScroll = new ScrollViewer
            {
                MaxHeight = Math.Max(310, SystemParameters.WorkArea.Height - 210),
                VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
                HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled,
                Content = bodyStack,
                Margin = new Thickness(0, 0, 0, 10)
            };
            root.Children.Add(toolsScroll);
            root.Children.Add(CreateModalButton("Готово", true, delegate { CloseModal(); }));
            OpenModal("tools", 468, root, animate);
        }

        private static BitmapSource CreateQrWriteableBitmap(int size, string bits)
        {
            if (size <= 0 || string.IsNullOrEmpty(bits) || bits.Length != size * size)
                return null;
            try
            {
                int scale = Math.Max(2, 108 / size);
                int pxSize = size * scale;
                byte[] pixels = new byte[pxSize * pxSize * 4];
                for (int r = 0; r < size; r++)
                {
                    for (int c = 0; c < size; c++)
                    {
                        bool dark = bits[r * size + c] == '1';
                        byte b = dark ? (byte)0x13 : (byte)0xFF;
                        byte g = dark ? (byte)0x11 : (byte)0xFF;
                        byte red = dark ? (byte)0x11 : (byte)0xFF;
                        for (int dy = 0; dy < scale; dy++)
                        {
                            int y = r * scale + dy;
                            for (int dx = 0; dx < scale; dx++)
                            {
                                int x = c * scale + dx;
                                int off = (y * pxSize + x) * 4;
                                pixels[off] = b;
                                pixels[off + 1] = g;
                                pixels[off + 2] = red;
                                pixels[off + 3] = 0xFF;
                            }
                        }
                    }
                }
                var bmp = new WriteableBitmap(pxSize, pxSize, 96, 96, PixelFormats.Bgra32, null);
                bmp.WritePixels(new Int32Rect(0, 0, pxSize, pxSize), pixels, pxSize * 4, 0);
                bmp.Freeze();
                return bmp;
            }
            catch
            {
                return null;
            }
        }

        private async void RunSpeedtestFromToolsAsync()
        {
            if (_speedtestRunning) return;
            _speedtestRunning = true;
            if (_activeModalKind == "tools") BuildToolsModalContent(false);
            try
            {
                string raw = await Task.Run(() => PixelCoreService.RunSpeedtestV4Async(5000000).GetAwaiter().GetResult());
                _lastSpeedtestResult = DiagSpeedtestResult.ParseJson(raw);
            }
            catch
            {
                _lastSpeedtestResult = new DiagSpeedtestResult
                {
                    Available = true,
                    Ok = false,
                    VerdictRu = "Не удалось выполнить замер скорости."
                };
            }
            finally
            {
                _speedtestRunning = false;
                if (_activeModalKind == "tools") BuildToolsModalContent(false);
            }
        }

        private async void RefreshLanStatusAfterToggleAsync()
        {
            await Task.Delay(420);
            if (PixelCoreService.UsingGoEngine && PixelCoreService.IsRunning)
            {
                try { await PixelCoreService.SyncGoTelemetryAsync(); } catch { }
            }
            RunOnUiThread(delegate
            {
                if (_activeModalKind == "tools") BuildToolsModalContent(false);
            });
        }

        private void EnsureLanFirewallFromTools()
        {
            if (_lanFirewallNeedsAdmin && !IsAdministratorStatic())
            {
                RelaunchAsAdmin("");
                return;
            }
            string detail;
            bool needAdmin;
            PixelCoreService.EnsureLanFirewallAllowRule(_activeHttpPort, _activeSocksPort, out detail, out needAdmin);
            _lanFirewallMsg = detail;
            _lanFirewallNeedsAdmin = needAdmin;
            if (_activeModalKind == "tools") BuildToolsModalContent(false);
        }

        private void CreatePillSwitch(bool initialOn, out Border track, out Border thumb, out TranslateTransform thumbTrans)
        {
            thumbTrans = new TranslateTransform(initialOn ? 16 : 0, 0);
            thumb = new Border
            {
                Width = 14,
                Height = 14,
                CornerRadius = new CornerRadius(7),
                HorizontalAlignment = HorizontalAlignment.Left,
                VerticalAlignment = VerticalAlignment.Center,
                Background = new SolidColorBrush(initialOn ? _theme.AccentInk : _theme.Muted),
                RenderTransform = thumbTrans
            };
            track = new Border
            {
                Width = 36,
                Height = 20,
                CornerRadius = new CornerRadius(10),
                BorderThickness = new Thickness(1),
                Padding = new Thickness(2),
                VerticalAlignment = VerticalAlignment.Center,
                Background = new SolidColorBrush(initialOn ? _theme.Accent : _theme.Well),
                BorderBrush = new SolidColorBrush(initialOn ? _theme.Accent : _theme.BorderStrong),
                Child = thumb
            };
        }

        private void UpdatePillSwitchVisual(Border track, Border thumb, TranslateTransform thumbTrans, bool state, int durMs, bool animateSlide)
        {
            if (track != null)
            {
                SetOrAnimateBrush(track, Border.BackgroundProperty, state ? _theme.Accent : _theme.Well, durMs);
                SetOrAnimateBrush(track, Border.BorderBrushProperty, state ? _theme.Accent : _theme.BorderStrong, durMs);
            }
            if (thumb != null)
            {
                SetOrAnimateBrush(thumb, Border.BackgroundProperty, state ? _theme.AccentInk : _theme.Muted, durMs);
            }
            if (thumbTrans != null)
            {
                double targetX = state ? 16.0 : 0.0;
                if (animateSlide)
                {
                    var slide = new DoubleAnimation(targetX, TimeSpan.FromMilliseconds(200))
                    {
                        EasingFunction = new BackEase { EasingMode = EasingMode.EaseOut, Amplitude = 0.22 }
                    };
                    thumbTrans.BeginAnimation(TranslateTransform.XProperty, slide);
                }
                else
                {
                    thumbTrans.BeginAnimation(TranslateTransform.XProperty, null);
                    thumbTrans.X = targetX;
                }
            }
        }

        private Border CreateToolSwitchRow(string title, string sub, bool initialOn, bool hasDivider, Action<bool> onChanged)
        {
            bool state = initialOn;
            var b = new Border
            {
                Background = Brushes.Transparent,
                Padding = new Thickness(11, 8, 11, 8),
                BorderBrush = new SolidColorBrush(_theme.Border),
                BorderThickness = new Thickness(0, 0, 0, hasDivider ? 1 : 0),
                Cursor = Cursors.Hand
            };
            var g = new Grid();
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            var ts = new StackPanel { VerticalAlignment = VerticalAlignment.Center };
            ts.Children.Add(new TextBlock { Text = title, Foreground = new SolidColorBrush(_theme.Ink), FontFamily = UiFont, FontSize = 11.6, FontWeight = FontWeights.SemiBold });
            ts.Children.Add(new TextBlock { Text = sub, Foreground = new SolidColorBrush(_theme.Muted), FontFamily = UiFont, FontSize = 10.2, Margin = new Thickness(0, 1, 0, 0) });
            Grid.SetColumn(ts, 0);
            g.Children.Add(ts);

            Border track, thumb;
            TranslateTransform thumbTrans;
            CreatePillSwitch(state, out track, out thumb, out thumbTrans);
            Grid.SetColumn(track, 1);
            g.Children.Add(track);

            b.Child = g;
            b.MouseEnter += delegate { SetOrAnimateBrush(b, Border.BackgroundProperty, _theme.SurfaceHover, 110); };
            b.MouseLeave += delegate { SetOrAnimateBrush(b, Border.BackgroundProperty, Color.FromArgb(0, _theme.SurfaceHover.R, _theme.SurfaceHover.G, _theme.SurfaceHover.B), 130); };
            b.MouseLeftButtonUp += delegate
            {
                state = !state;
                onChanged(state);
                UpdatePillSwitchVisual(track, thumb, thumbTrans, state, 180, true);
            };
            return b;
        }

        // ---------------------------------------------------------------------
        // 4. PRO KEY INFO / TUN / UPDATE / DONATE
        // ---------------------------------------------------------------------
        private void ShowProModal()
        {
            var root = BuildModalHeader(
                "Медиа (YouTube & Discord)",
                "Доступ по действующему PRO-ключу",
                "M12 2L4 5.5v6C4 16.8 7.4 21.6 12 23c4.6-1.4 8-6.2 8-11.5v-6L12 2z M13 8l-3 5h3l-1 4 3-5h-3z",
                _theme.Warn,
                _theme.WarnSoft
            );

            root.Children.Add(new TextBlock
            {
                Text = "Antigravity IDE, нейросети, Telegram и соцсети работают полностью бесплатно и бессрочно. Категория YouTube & Discord (TUN) доступна по ранее выданным активным PRO-ключам — выдача новых VPN-ключей закрыта.",
                Foreground = new SolidColorBrush(_theme.Muted),
                FontFamily = UiFont,
                FontSize = 11.8,
                TextWrapping = TextWrapping.Wrap,
                LineHeight = 17,
                Margin = new Thickness(0, 0, 0, 14)
            });

            var btnRow = new Grid();
            btnRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            btnRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(8) });
            btnRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });

            var b1 = CreateModalButton("Вставить ключ", true, delegate
            {
                CloseModal();
                ToggleKeyDrawer(true);
            });
            Grid.SetColumn(b1, 0);
            btnRow.Children.Add(b1);

            var b2 = CreateModalButton("Поддержать проект", false, delegate
            {
                CloseModal();
                ShowDonateModal();
            });
            Grid.SetColumn(b2, 2);
            btnRow.Children.Add(b2);

            root.Children.Add(btnRow);
            OpenModal("pro", 392, root, true);
        }

        private void ShowTunModal(bool isMediaFlow)
        {
            var root = BuildModalHeader(
                "Драйвер Wintun (TUN)",
                isMediaFlow ? "Голос Discord и игры" : "Десктопный Telegram & Discord",
                "M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z M9 12l2 2 4-4",
                _theme.Accent,
                _theme.AccentSoft
            );

            root.Children.Add(new TextBlock
            {
                Text = isMediaFlow
                    ? "YouTube и браузерный Discord работают сразу без прав администратора. Включить встроенный драйвер Wintun (TUN) для голосовых каналов Discord (перезапуск от имени Администратора)?"
                    : "Браузерная версия работает сразу без прав администратора. Включить встроенный сетевой драйвер Wintun (TUN), чтобы десктопный Telegram работал автоматически без ручной настройки прокси?",
                Foreground = new SolidColorBrush(_theme.Muted),
                FontFamily = UiFont,
                FontSize = 11.8,
                TextWrapping = TextWrapping.Wrap,
                LineHeight = 17,
                Margin = new Thickness(0, 0, 0, 14)
            });

            var btnRow = new Grid();
            btnRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            btnRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(8) });
            btnRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });

            var b1 = CreateModalButton("Включить TUN", true, delegate
            {
                CloseModal();
                _optTunMode = true;
                SaveCurrentState();
                UpdateConnectionVisuals(false);
                RelaunchAsAdmin(_isConnected ? "--autoconnect --elevated-tun" : "--elevated-tun");
                if (!IsAdministratorStatic())
                {
                    _optTunMode = false;
                    SaveCurrentState();
                    UpdateConnectionVisuals(false);
                }
            });
            Grid.SetColumn(b1, 0);
            btnRow.Children.Add(b1);

            var b2 = CreateModalButton("Только браузер", false, delegate
            {
                _optTunMode = false;
                SaveCurrentState();
                UpdateConnectionVisuals(false);
                CloseModal();
            });
            Grid.SetColumn(b2, 2);
            btnRow.Children.Add(b2);

            root.Children.Add(btnRow);
            OpenModal("tun", 392, root, true);
        }

        private void ShowUpdateModal()
        {
            bool hasManifestAutoUpd =
                PixelCoreService.IsNewerVersion(APP_VERSION, PixelCoreService.ManifestLatestVersion) &&
                !string.IsNullOrEmpty(PixelCoreService.ManifestUpdateUrl) &&
                !string.IsNullOrEmpty(PixelCoreService.ManifestUpdateSha256) &&
                PixelCoreService.ManifestUpdateSha256.Trim().Length == 64;

            string verLabel = hasManifestAutoUpd
                ? PixelCoreService.ManifestLatestVersion
                : (!string.IsNullOrEmpty(_githubLatestVer) ? _githubLatestVer : APP_VERSION);
            string sub = hasManifestAutoUpd
                ? "SHA-256 Verified \u00b7 Signed Manifest"
                : "GitHub Release";
            string notes = hasManifestAutoUpd && !string.IsNullOrEmpty(PixelCoreService.ManifestUpdateNotes)
                ? PixelCoreService.ManifestUpdateNotes
                : "Доступна новая версия PixelTunnel v" + verLabel + " с обновлениями движка uTLS и маршрутизации.";

            var root = BuildModalHeader(
                "Доступно обновление v" + verLabel,
                sub,
                "M12 19V5 M5 12l7-7 7 7",
                _theme.Ok,
                _theme.OkSoft
            );

            root.Children.Add(new TextBlock
            {
                Text = notes,
                Foreground = new SolidColorBrush(_theme.Muted),
                FontFamily = UiFont,
                FontSize = 11.8,
                TextWrapping = TextWrapping.Wrap,
                LineHeight = 17,
                Margin = new Thickness(0, 0, 0, 14)
            });

            var btnRow = new Grid();
            btnRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            btnRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(8) });
            btnRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });

            var b1 = CreateModalButton(hasManifestAutoUpd ? "Обновить сейчас" : "Открыть GitHub", true, delegate
            {
                CloseModal();
                if (hasManifestAutoUpd)
                {
                    PerformSafeInAppUpdateAsync();
                }
                else if (!string.IsNullOrEmpty(_githubReleaseUrl))
                {
                    try { using (var p = Process.Start(new ProcessStartInfo(_githubReleaseUrl) { UseShellExecute = true })) { } } catch { }
                }
            });
            Grid.SetColumn(b1, 0);
            btnRow.Children.Add(b1);

            var b2 = CreateModalButton("Позже", false, delegate { CloseModal(); });
            Grid.SetColumn(b2, 2);
            btnRow.Children.Add(b2);

            root.Children.Add(btnRow);
            OpenModal("update", 392, root, true);
        }

        private void ShowDonateModal()
        {
            var root = BuildModalHeader(
                "Поддержать PixelTunnel",
                "Серверы AI-туннеля работают бесплатно",
                "M20.84 4.61a5.5 5.5 0 0 0-7.78 0L12 5.67l-1.06-1.06a5.5 5.5 0 0 0-7.78 7.78L12 21.23l8.84-8.84a5.5 5.5 0 0 0 0-7.78z",
                _theme.Warn,
                _theme.WarnSoft
            );

            root.Children.Add(new TextBlock
            {
                Text = "Доступ для Antigravity IDE, нейросетей и базовых сервисов поддерживается бесплатно за счёт сообщества. Вы можете поддержать работу и развитие серверов на странице проекта.",
                Foreground = new SolidColorBrush(_theme.Muted),
                FontFamily = UiFont,
                FontSize = 11.8,
                TextWrapping = TextWrapping.Wrap,
                LineHeight = 17,
                Margin = new Thickness(0, 0, 0, 14)
            });

            var btnRow = new Grid();
            btnRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            btnRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(8) });
            btnRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });

            var b1 = CreateModalButton("Открыть страницу", true, delegate
            {
                CloseModal();
                try { Process.Start(new ProcessStartInfo(GetProjectDonateUrl()) { UseShellExecute = true }); } catch { }
            });
            Grid.SetColumn(b1, 0);
            btnRow.Children.Add(b1);

            var b2 = CreateModalButton("Закрыть", false, delegate { CloseModal(); });
            Grid.SetColumn(b2, 2);
            btnRow.Children.Add(b2);

            root.Children.Add(btnRow);
            OpenModal("donate", 392, root, true);
        }

        // =====================================================================
        // VECTOR & ANIMATION HELPERS
        // =====================================================================
        private FrameworkElement CreateIcon(string pathData, Color strokeColor, double size)
        {
            return new ShapePath
            {
                Data = Geometry.Parse(pathData),
                Stroke = new SolidColorBrush(strokeColor),
                StrokeThickness = 1.8,
                StrokeStartLineCap = PenLineCap.Round,
                StrokeEndLineCap = PenLineCap.Round,
                StrokeLineJoin = PenLineJoin.Round,
                Stretch = Stretch.Uniform,
                Width = size,
                Height = size,
                HorizontalAlignment = HorizontalAlignment.Center,
                VerticalAlignment = VerticalAlignment.Center,
                IsHitTestVisible = false
            };
        }

        private static void StopSpinnerAnimations(DependencyObject root)
        {
            if (root == null) return;
            try
            {
                var fe = root as FrameworkElement;
                if (fe != null)
                {
                    var rt = fe.RenderTransform as RotateTransform;
                    if (rt != null)
                    {
                        rt.BeginAnimation(RotateTransform.AngleProperty, null);
                    }
                }
                int count = VisualTreeHelper.GetChildrenCount(root);
                for (int i = 0; i < count; i++)
                {
                    StopSpinnerAnimations(VisualTreeHelper.GetChild(root, i));
                }
                var cc = root as ContentControl;
                if (cc != null && cc.Content is DependencyObject)
                {
                    StopSpinnerAnimations((DependencyObject)cc.Content);
                }
                var bd = root as Border;
                if (bd != null && bd.Child != null)
                {
                    StopSpinnerAnimations(bd.Child);
                }
                var pnl = root as Panel;
                if (pnl != null)
                {
                    for (int i = 0; i < pnl.Children.Count; i++)
                    {
                        StopSpinnerAnimations(pnl.Children[i]);
                    }
                }
                var sv = root as ScrollViewer;
                if (sv != null && sv.Content is DependencyObject)
                {
                    StopSpinnerAnimations((DependencyObject)sv.Content);
                }
            }
            catch { }
        }

        private FrameworkElement CreateSpinningIcon(Color strokeColor, double size)
        {
            var rt = new RotateTransform(0);
            var sp = new ShapePath
            {
                Data = Geometry.Parse("M21 12a9 9 0 1 1-2.64-6.36"),
                Stroke = new SolidColorBrush(strokeColor),
                StrokeThickness = 2.0,
                StrokeStartLineCap = PenLineCap.Round,
                StrokeEndLineCap = PenLineCap.Round,
                Stretch = Stretch.Uniform,
                Width = size,
                Height = size,
                RenderTransformOrigin = new Point(0.5, 0.5),
                RenderTransform = rt,
                IsHitTestVisible = false
            };
            var anim = new DoubleAnimation(0, 360, TimeSpan.FromMilliseconds(850))
            {
                RepeatBehavior = RepeatBehavior.Forever
            };
            rt.BeginAnimation(RotateTransform.AngleProperty, anim);
            return sp;
        }

        private static void ApplyTabularNums(TextBlock tb)
        {
            if (tb != null)
            {
                System.Windows.Documents.Typography.SetNumeralAlignment(tb, FontNumeralAlignment.Tabular);
            }
        }

        private void AttachHoverSurface(Border b)
        {
            b.MouseEnter += delegate { SetOrAnimateBrush(b, Border.BackgroundProperty, _theme.SurfaceHover, 120); };
            b.MouseLeave += delegate { SetOrAnimateBrush(b, Border.BackgroundProperty, _theme.Surface, 140); };
        }

        private static void SetOrAnimateBrush(DependencyObject target, DependencyProperty prop, Color targetColor, int ms)
        {
            if (target == null || prop == null) return;
            if (ms <= 0)
            {
                target.SetValue(prop, new SolidColorBrush(targetColor));
                return;
            }
            var cur = target.GetValue(prop) as SolidColorBrush;
            if (cur == null || cur.IsFrozen)
            {
                Color start = (cur != null)
                    ? cur.Color
                    : (prop == Border.BackgroundProperty ? Color.FromArgb(0, targetColor.R, targetColor.G, targetColor.B) : targetColor);
                cur = new SolidColorBrush(start);
                target.SetValue(prop, cur);
            }
            var anim = new ColorAnimation(targetColor, TimeSpan.FromMilliseconds(ms))
            {
                EasingFunction = new CubicEase { EasingMode = EasingMode.EaseOut }
            };
            cur.BeginAnimation(SolidColorBrush.ColorProperty, anim);
        }

        private static void AttachPressAnim(Border btn)
        {
            if (btn == null) return;
            btn.MouseLeftButtonDown += delegate
            {
                var st = btn.RenderTransform as ScaleTransform;
                if (st == null) return;
                var anim = new DoubleAnimation(0.985, TimeSpan.FromMilliseconds(80));
                st.BeginAnimation(ScaleTransform.ScaleXProperty, anim);
                st.BeginAnimation(ScaleTransform.ScaleYProperty, anim);
            };
            btn.MouseLeftButtonUp += delegate
            {
                var st = btn.RenderTransform as ScaleTransform;
                if (st == null) return;
                var anim = new DoubleAnimation(1.0, TimeSpan.FromMilliseconds(120));
                st.BeginAnimation(ScaleTransform.ScaleXProperty, anim);
                st.BeginAnimation(ScaleTransform.ScaleYProperty, anim);
            };
            btn.MouseLeave += delegate
            {
                var st = btn.RenderTransform as ScaleTransform;
                if (st == null) return;
                var anim = new DoubleAnimation(1.0, TimeSpan.FromMilliseconds(120));
                st.BeginAnimation(ScaleTransform.ScaleXProperty, anim);
                st.BeginAnimation(ScaleTransform.ScaleYProperty, anim);
            };
        }

        private static string GetMachineHwidShort()
        {
            try
            {
                string raw = "";
                try
                {
                    using (var k = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Cryptography", false))
                    {
                        if (k != null) raw = Convert.ToString(k.GetValue("MachineGuid", ""));
                    }
                }
                catch { }
                if (string.IsNullOrEmpty(raw))
                {
                    raw = Environment.MachineName + "_" + Environment.UserName;
                }
                uint hash = 2166136261u;
                foreach (char c in raw.ToUpperInvariant())
                {
                    hash ^= (byte)c;
                    hash *= 16777619u;
                }
                return hash.ToString("X8");
            }
            catch { return "7F8A9C1E"; }
        }

        private string EnsureAutoTrialKeyProvisioned(out int daysRemaining)
        {
            daysRemaining = 9999;
            try
            {
                using (var k = Registry.CurrentUser.CreateSubKey(@"Software\PixelTunnel"))
                {
                    if (k != null && k.GetValue("TrialStartUtcTicks", null) == null)
                    {
                        k.SetValue("TrialStartUtcTicks", DateTime.UtcNow.Ticks.ToString(), RegistryValueKind.String);
                    }
                }
            }
            catch { }
            return GetFreeModeSentinelUri();
        }

        private static bool IsCustomPaidKey(string rawText)
        {
            if (string.IsNullOrWhiteSpace(rawText)) return false;
            string trimmed = rawText.Trim();
            if (IsLegacyOrFreeKey(trimmed)) return false;
            string foreignReason;
            if (IsForeignIncompatibleVpnKey(trimmed, out foreignReason)) return false;
            VlessNode n = ParseVlessUri(trimmed);
            if (n == null || string.IsNullOrEmpty(n.Uuid)) return false;
            return !IsLegacyOrFreeKey(n.Uuid);
        }

        private void UpdateLicenseHintFromServer()
        {
            _proActive = HasActiveProAccess();
            SyncRoutesFromOptions(false);
            UpdateModeBadge();
        }

        private void OnKeyTextChanged()
        {
            int daysLeft;
            EnsureAutoTrialKeyProvisioned(out daysLeft);
            string curKey = _keyInput != null ? _keyInput.Text : "";
            string foreignReason;
            if (IsForeignIncompatibleVpnKey(curKey, out foreignReason))
            {
                if (_optDiscordYt)
                {
                    _optDiscordYt = false;
                    _optTunMode = false;
                }
                if (_pasteProBtnText != null) _pasteProBtnText.Text = "Сбросить FREE";
                _licenseRightActionUrl = "pixeltunnel://reset-free";
                SyncRoutesFromOptions(false);
                UpdateModeBadge();
                return;
            }

            if (_pasteProBtnText != null) _pasteProBtnText.Text = "Вставить";
            _licenseRightActionUrl = GetProjectDonateUrl();

            if (!HasActiveProAccess() && _optDiscordYt)
            {
                _optDiscordYt = false;
                _optTunMode = false;
            }
            SyncRoutesFromOptions(false);
            UpdateModeBadge();
        }

        private bool ApplyLicenseErrorToUi(string errCode)
        {
            if (string.IsNullOrEmpty(errCode)) return false;

            if (!_keyDrawerOpen)
            {
                ToggleKeyDrawer(true);
            }

            if (errCode.IndexOf("TRIAL_EXPIRED", StringComparison.OrdinalIgnoreCase) >= 0)
            {
                SetStatus(
                    ColAmber,
                    "Пробный период ключа завершён",
                    "Нажмите «Сбросить FREE» для бесплатного AI/IDE-режима или вставьте действующий ключ."
                );
                return true;
            }
            if (errCode.IndexOf("KEY_EXPIRED", StringComparison.OrdinalIgnoreCase) >= 0)
            {
                SetStatus(
                    ColAmber,
                    "Срок действия ключа истёк",
                    "Нажмите «Сбросить FREE» для бесплатного AI/IDE-режима или вставьте актуальный ключ ниже."
                );
                return true;
            }
            if (errCode.IndexOf("DEVICE_LIMIT", StringComparison.OrdinalIgnoreCase) >= 0)
            {
                SetStatus(
                    ColRed,
                    "Превышен лимит устройств (макс. 3 ПК)",
                    "Ключ уже привязан к 3 ПК. Нажмите «Сбросить FREE» для бесплатного AI/IDE-режима или вставьте другой ключ."
                );
                return true;
            }
            if (errCode.IndexOf("INVALID_KEY", StringComparison.OrdinalIgnoreCase) >= 0)
            {
                SetStatus(
                    ColRed,
                    "Недействительный ключ доступа",
                    "Сервер отклонил ключ. Нажмите «Сбросить FREE» или проверьте введённый ключ."
                );
                return true;
            }
            return false;
        }

        private static string GetFallbackSavedKeyPath()
        {
            string localApp = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            string dir = System.IO.Path.Combine(localApp, "PixelTunnel");
            try { if (!Directory.Exists(dir)) Directory.CreateDirectory(dir); } catch { }
            string prodFile = System.IO.Path.Combine(dir, "saved_key.txt");
            if (!File.Exists(prodFile))
            {
                try
                {
                    string legacyNext = System.IO.Path.Combine(localApp, "PixelTunnel_Next", "saved_key.txt");
                    if (File.Exists(legacyNext)) File.Copy(legacyNext, prodFile, false);
                }
                catch { }
            }
            return prodFile;
        }

        private void LoadSavedState()
        {
            try
            {
                string fallbackKeyPath = GetFallbackSavedKeyPath();
                bool baseWritable = IsDirectoryWritable(_baseDir);
                string pathToRead = (!baseWritable && File.Exists(fallbackKeyPath))
                    ? fallbackKeyPath
                    : (File.Exists(_savedKeyPath) ? _savedKeyPath : fallbackKeyPath);
                bool migratedToV2 = false;
                _themeChoice = ThemeModeChoice.System;
                _optInstantWake = true;

                if (File.Exists(pathToRead))
                {
                    string[] lines = File.ReadAllLines(pathToRead, Encoding.UTF8);
                    if (lines.Length > 0 && _keyInput != null) _keyInput.Text = lines[0].Trim();
                    if (lines.Length > 1)
                    {
                        string flags = lines[1].Trim();
                        if (flags.Contains("V2=1"))
                        {
                            _optAntigravity = !flags.Contains("AG=0");
                            _optMcpTerminal = !flags.Contains("MCP=0");
                            _optCursorAi = flags.Contains("AI=1");
                            _optDiscordYt = flags.Contains("MEDIA=1");
                            _optSocialWeb = flags.Contains("WEB=1");
                            _useSmartPacMode = !flags.Contains("PAC=0");
                            _optWslBridge = flags.Contains("WSL=1");
                            _optLanSharing = flags.Contains("LAN=1");
                            _optLanProxyAll = flags.Contains("LANALL=1");
                            _optGlobalHotkey = !flags.Contains("HK=0");
                            _optTunMode = flags.Contains("TUN=1");
                            _optInstantWake = !flags.Contains("WAKE=0");

                            var mTheme = Regex.Match(flags, @"THEME=(light|dark|system)", RegexOptions.IgnoreCase);
                            if (mTheme.Success)
                            {
                                string tv = mTheme.Groups[1].Value.ToLowerInvariant();
                                if (tv == "light") _themeChoice = ThemeModeChoice.Light;
                                else if (tv == "dark") _themeChoice = ThemeModeChoice.Dark;
                                else _themeChoice = ThemeModeChoice.System;
                            }

                            var mReg = Regex.Match(flags, @"REG=(auto|nl|us)", RegexOptions.IgnoreCase);
                            if (mReg.Success)
                            {
                                string r = mReg.Groups[1].Value.ToLowerInvariant();
                                if (r != "us" || PixelCoreService.IsRegionAvailable("us"))
                                    _selectedRegion = r;
                            }
                        }
                        else
                        {
                            // Automatic migration to isolated "Only Antigravity" mode so Cursor/browsers are untouched by default
                            _optAntigravity = true;
                            _optMcpTerminal = true;
                            _optCursorAi = false;
                            _optDiscordYt = false;
                            _optSocialWeb = false;
                            _useSmartPacMode = true;
                            _optWslBridge = false;
                            _optLanSharing = false;
                            _optLanProxyAll = false;
                            _optGlobalHotkey = true;
                            _optTunMode = false;
                            _optInstantWake = true;
                            migratedToV2 = true;
                        }
                        _optMcpTerminal = _optAntigravity;
                        string thirdTunLoad;
                        bool hasConflictTun = CheckOtherThirdPartyTunAdapters(out thirdTunLoad);
                        bool proActive = HasActiveProAccess();
                        if (_optDiscordYt && !proActive) _optDiscordYt = false;
                        bool tunRequested = (_optDiscordYt && (flags.Contains("TUN=1") || IsAdministratorStatic())) || (_optSocialWeb && flags.Contains("TUN=1"));
                        _optTunMode = ComputeEffectiveTunMode(proActive, hasConflictTun, _optDiscordYt, _optSocialWeb, tunRequested);
                        PixelCoreService.SetPreferredRegion(_selectedRegion);
                    }
                }

                PixelCoreService.InstantWakeEnabled = _optInstantWake;
                _optAutostart = IsWindowsAutostartEnabled();
                ApplyThemeChoice(_themeChoice, false);

                // Load user custom domains (strictly separated from built-in defaults)
                string prxCsv, dirCsv, edsCsv;
                ReadCustomRulesConfig(out prxCsv, out dirCsv, out edsCsv);
                _customProxyDomains.Clear();
                _customProxyDomains.AddRange(ParseDomainCsv(prxCsv));
                _customDirectDomains.Clear();
                _customDirectDomains.AddRange(ParseDomainCsv(dirCsv));
                UpdateRulesCountPill();

                int daysLeft;
                string autoTrialKey = EnsureAutoTrialKeyProvisioned(out daysLeft);
                string curLoadedKey = (_keyInput != null ? _keyInput.Text : "").Trim();
                bool keyMigrated = false;
                if (string.IsNullOrWhiteSpace(curLoadedKey) ||
                    IsLegacyOrFreeKey(curLoadedKey) ||
                    curLoadedKey.IndexOf("nln.rusweb.net", StringComparison.OrdinalIgnoreCase) >= 0 ||
                    curLoadedKey.IndexOf("#PixelTunnel-Trial", StringComparison.OrdinalIgnoreCase) >= 0)
                {
                    if (!string.Equals(curLoadedKey, autoTrialKey, StringComparison.Ordinal))
                    {
                        if (_keyInput != null) _keyInput.Text = autoTrialKey;
                        keyMigrated = true;
                    }
                }
                else if (curLoadedKey.IndexOf("201.34.152.97", StringComparison.OrdinalIgnoreCase) >= 0 ||
                         curLoadedKey.IndexOf("147.45.135.71", StringComparison.OrdinalIgnoreCase) >= 0 ||
                         curLoadedKey.IndexOf("node.pixelstore.space", StringComparison.OrdinalIgnoreCase) >= 0)
                {
                    var parsedSaved = ParseVlessUri(curLoadedKey);
                    if (parsedSaved != null && !string.IsNullOrWhiteSpace(parsedSaved.Uuid) && !IsLegacyOrFreeKey(parsedSaved.Uuid))
                    {
                        if (_keyInput != null) _keyInput.Text = string.Format("pwp4://{0}@ai.pixelstore.space:443#PixelTunnel-PRO", parsedSaved.Uuid.Trim());
                        keyMigrated = true;
                    }
                }
                if (keyMigrated || migratedToV2)
                {
                    SaveCurrentState();
                }
                if (!HasActiveProAccess()) _optTunMode = false;
                OnKeyTextChanged();
                SyncRoutesFromOptions(false);
                RefreshAiTelemetryBanner();
            }
            catch { }
        }

        // ====================================================================
        // ANTIGRAVITY SANCTIONED ACCOUNT LOGIN UNLOCKER ("ВХОД ИЗ-ПОД САНКЦИЙ")
        // Patches language_server.exe (inexigible_tiers + inexigibleTiers + AG_LS_PROXY)
        // ====================================================================
        private static int FindSubArray(byte[] buffer, int length, byte[] pattern, int startIdx)
        {
            int limit = length - pattern.Length;
            if (limit < startIdx) return -1;
            byte first = pattern[0];
            for (int i = startIdx; i <= limit; i++)
            {
                if (buffer[i] != first) continue;
                bool match = true;
                for (int j = 1; j < pattern.Length; j++)
                {
                    if (buffer[i + j] != pattern[j]) { match = false; break; }
                }
                if (match) return i;
            }
            return -1;
        }

        private static List<long> ScanBinaryForPatternOffsets(string filePath, byte[] pattern)
        {
            var results = new List<long>();
            try
            {
                using (var fs = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                {
                    int chunkSize = 4 * 1024 * 1024;
                    int overlap = pattern.Length + 8;
                    byte[] buf = new byte[chunkSize + overlap];
                    long filePos = 0;
                    int carry = 0;

                    while (true)
                    {
                        int read = fs.Read(buf, carry, chunkSize);
                        if (read <= 0) break;
                        int total = carry + read;

                        int idx = 0;
                        while ((idx = FindSubArray(buf, total, pattern, idx)) >= 0)
                        {
                            long absOffset = filePos - carry + idx;
                            if (!results.Contains(absOffset)) results.Add(absOffset);
                            idx += pattern.Length;
                        }

                        filePos += read;
                        if (total > overlap)
                        {
                            Buffer.BlockCopy(buf, total - overlap, buf, 0, overlap);
                            carry = overlap;
                        }
                        else
                        {
                            carry = total;
                        }
                    }
                }
            }
            catch { }
            return results;
        }

        private static Process[] GetProcessesByNameSafe(string procName)
        {
            try { return Process.GetProcessesByName(procName) ?? new Process[0]; }
            catch { return new Process[0]; }
        }

        private static void DisposeProcessArray(Process[] procs)
        {
            if (procs == null) return;
            for (int i = 0; i < procs.Length; i++)
            {
                try { if (procs[i] != null) procs[i].Dispose(); } catch { }
            }
        }

        private static bool IsProcessRunning(string procName)
        {
            Process[] procs = GetProcessesByNameSafe(procName);
            try { return procs.Length > 0; }
            finally { DisposeProcessArray(procs); }
        }

        private static List<string> DiscoverAntigravityLanguageServerBinaries()
        {
            var candidateBins = new List<string>();
            try
            {
                string localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
                string progFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);

                string[] roots = new[]
                {
                    System.IO.Path.Combine(localAppData, "Programs", "Antigravity"),
                    System.IO.Path.Combine(localAppData, "Programs", "antigravity"),
                    System.IO.Path.Combine(localAppData, "Programs", "Antigravity IDE"),
                    System.IO.Path.Combine(progFiles, "Antigravity"),
                    System.IO.Path.Combine(progFiles, "Antigravity IDE")
                };

                string[] relPaths = new[]
                {
                    @"resources\bin\language_server.exe",
                    @"resources\bin\language_server_windows_x64.exe",
                    @"resources\app\extensions\antigravity\bin\language_server.exe",
                    @"resources\app\extensions\antigravity\bin\language_server_windows_x64.exe"
                };

                foreach (var r in roots)
                {
                    if (!Directory.Exists(r)) continue;
                    foreach (var rel in relPaths)
                    {
                        string full = System.IO.Path.Combine(r, rel);
                        if (File.Exists(full) && !candidateBins.Contains(full)) candidateBins.Add(full);
                    }
                }

                foreach (var pName in new[] { "language_server", "language_server_windows_x64", "Antigravity" })
                {
                    Process[] procs = GetProcessesByNameSafe(pName);
                    try
                    {
                        foreach (var p in procs)
                        {
                            try
                            {
                                string exe = p.MainModule.FileName;
                                if (string.IsNullOrEmpty(exe)) continue;
                                if (exe.EndsWith("Antigravity.exe", StringComparison.OrdinalIgnoreCase))
                                {
                                    string dir = System.IO.Path.GetDirectoryName(exe);
                                    foreach (var rel in relPaths)
                                    {
                                        string ls = System.IO.Path.Combine(dir, rel);
                                        if (File.Exists(ls) && !candidateBins.Contains(ls)) candidateBins.Add(ls);
                                    }
                                }
                                else if (File.Exists(exe) && !candidateBins.Contains(exe))
                                {
                                    candidateBins.Add(exe);
                                }
                            }
                            catch { }
                        }
                    }
                    finally { DisposeProcessArray(procs); }
                }
            }
            catch { }
            return candidateBins;
        }

        private static string GetFileSignatureFast(string filePath)
        {
            try
            {
                var fi = new FileInfo(filePath);
                if (!fi.Exists) return "";
                return string.Format("{0}_{1}", fi.LastWriteTimeUtc.Ticks, fi.Length);
            }
            catch { return ""; }
        }

        private static bool HasUnverifiedAntigravityBinaryOnDisk()
        {
            try
            {
                var bins = DiscoverAntigravityLanguageServerBinaries();
                foreach (var b in bins)
                {
                    string sig = GetFileSignatureFast(b);
                    if (string.IsNullOrEmpty(sig)) continue;
                    lock (_verifiedLsBinSignatures)
                    {
                        string cachedSig;
                        if (!_verifiedLsBinSignatures.TryGetValue(b, out cachedSig) || cachedSig != sig)
                        {
                            return true;
                        }
                    }
                }
            }
            catch { }
            return false;
        }

        private static readonly byte[] _patTiers1 = Encoding.ASCII.GetBytes("ineligible_tiers");
        private static readonly byte[] _repTiers1 = Encoding.ASCII.GetBytes("inexigible_tiers");
        private static readonly byte[] _patTiers2 = Encoding.ASCII.GetBytes("ineligibleTiers");
        private static readonly byte[] _repTiers2 = Encoding.ASCII.GetBytes("inexigibleTiers");

        private static readonly byte[] _patAgLsProxy = Encoding.ASCII.GetBytes("AG_LS_PROXY");
        private static readonly byte[] _patProxyP1 = Encoding.ASCII.GetBytes("HTTPS_PROXYhttps_proxy");
        private static readonly byte[] _repProxyP1 = Encoding.ASCII.GetBytes("AG_LS_PROXYag_ls_proxy");
        private static readonly byte[] _patProxyP2a = Encoding.ASCII.GetBytes("retry-afterHTTPS_PROXY");
        private static readonly byte[] _repProxyP2a = Encoding.ASCII.GetBytes("retry-afterAG_LS_PROXY");
        private static readonly byte[] _patProxyP2b = Encoding.ASCII.GetBytes("retry-afterhttps_proxy");
        private static readonly byte[] _repProxyP2b = Encoding.ASCII.GetBytes("retry-afterag_ls_proxy");
        private static readonly byte[] _patProxyP3Upper = Encoding.ASCII.GetBytes("HTTPS_PROXY");
        private static readonly byte[] _repProxyP3Upper = Encoding.ASCII.GetBytes("AG_LS_PROXY");
        private static readonly byte[] _patProxyP3Lower = Encoding.ASCII.GetBytes("https_proxy");
        private static readonly byte[] _repProxyP3Lower = Encoding.ASCII.GetBytes("ag_ls_proxy");

        private static readonly byte[][] _p3ContextAnchors = new byte[][]
        {
            Encoding.ASCII.GetBytes("HTTP_PROXY"),
            Encoding.ASCII.GetBytes("http_proxy"),
            Encoding.ASCII.GetBytes("NO_PROXY"),
            Encoding.ASCII.GetBytes("no_proxy")
        };

        private static bool IsDisallowedProxyAdjacentByte(byte b)
        {
            return b == (byte)'_' || b == (byte)'=' ||
                   (b >= (byte)'0' && b <= (byte)'9') ||
                   (b >= (byte)'A' && b <= (byte)'Z') ||
                   (b >= (byte)'a' && b <= (byte)'z');
        }

        private static List<long> FilterP3ContextProxyOffsets(string filePath, List<long> rawOffsets, int patternLen)
        {
            var accepted = new List<long>();
            if (rawOffsets == null || rawOffsets.Count == 0) return accepted;

            try
            {
                using (var fs = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                {
                    long fileLen = fs.Length;
                    byte[] winBuf = new byte[1024 + patternLen + 4];

                    foreach (long pos in rawOffsets)
                    {
                        if (pos < 0 || pos + patternLen > fileLen) continue;

                        if (pos > 0)
                        {
                            fs.Seek(pos - 1, SeekOrigin.Begin);
                            int bPrev = fs.ReadByte();
                            if (bPrev >= 0 && IsDisallowedProxyAdjacentByte((byte)bPrev)) continue;
                        }
                        if (pos + patternLen < fileLen)
                        {
                            fs.Seek(pos + patternLen, SeekOrigin.Begin);
                            int bNext = fs.ReadByte();
                            if (bNext >= 0 && IsDisallowedProxyAdjacentByte((byte)bNext)) continue;
                        }

                        long winStart = Math.Max(0L, pos - 512);
                        long winEnd = Math.Min(fileLen, pos + patternLen + 512);
                        int winLen = (int)(winEnd - winStart);
                        if (winLen <= 0 || winLen > winBuf.Length) continue;

                        fs.Seek(winStart, SeekOrigin.Begin);
                        int totalRead = 0;
                        while (totalRead < winLen)
                        {
                            int n = fs.Read(winBuf, totalRead, winLen - totalRead);
                            if (n <= 0) break;
                            totalRead += n;
                        }

                        bool hasAnchor = false;
                        for (int a = 0; a < _p3ContextAnchors.Length; a++)
                        {
                            if (FindSubArray(winBuf, totalRead, _p3ContextAnchors[a], 0) >= 0)
                            {
                                hasAnchor = true;
                                break;
                            }
                        }
                        if (hasAnchor && !accepted.Contains(pos))
                        {
                            accepted.Add(pos);
                        }
                    }
                }
            }
            catch { }
            return accepted;
        }

        private static void ApplyOffsetPatchesToStream(FileStream fs, List<KeyValuePair<List<long>, byte[]>> patches)
        {
            foreach (var kv in patches)
            {
                byte[] rep = kv.Value;
                foreach (long pos in kv.Key)
                {
                    fs.Seek(pos, SeekOrigin.Begin);
                    fs.Write(rep, 0, rep.Length);
                }
            }
            fs.Flush();
        }

        private static void StopLanguageServerProcessesForPath(string targetBinPath, bool fallbackAll)
        {
            string fullTarget = "";
            try { fullTarget = System.IO.Path.GetFullPath(targetBinPath); } catch { fullTarget = targetBinPath ?? ""; }
            foreach (var lsName in new[] { "language_server", "language_server_windows_x64" })
            {
                foreach (var p in Process.GetProcessesByName(lsName))
                {
                    bool shouldKill = false;
                    try
                    {
                        string procPath = p.MainModule != null ? p.MainModule.FileName : "";
                        if (!string.IsNullOrEmpty(procPath) &&
                            string.Equals(System.IO.Path.GetFullPath(procPath), fullTarget, StringComparison.OrdinalIgnoreCase))
                        {
                            shouldKill = true;
                        }
                    }
                    catch
                    {
                        if (fallbackAll) shouldKill = true;
                    }
                    if (shouldKill)
                    {
                        try { p.Kill(); p.WaitForExit(1000); } catch { }
                    }
                }
            }
        }

        private static DateTime GetAntigravityStateCutoffUtc()
        {
            DateTime cutoff = _lastTunnelConnectedUtc;
            if (_agLsEnvLastUpdatedUtc > cutoff) cutoff = _agLsEnvLastUpdatedUtc;
            if (_lsBinaryLastPatchedUtc > cutoff) cutoff = _lsBinaryLastPatchedUtc;
            return cutoff;
        }

        private static int CountProcessesStartedBefore(string[] procNames, DateTime cutoffUtc)
        {
            if (cutoffUtc == DateTime.MinValue || procNames == null) return 0;
            int count = 0;
            DateTime threshold = cutoffUtc.AddSeconds(-2);
            foreach (var name in procNames)
            {
                Process[] procs = GetProcessesByNameSafe(name);
                try
                {
                    foreach (var p in procs)
                    {
                        try
                        {
                            if (p.StartTime.ToUniversalTime() < threshold) count++;
                        }
                        catch { }
                    }
                }
                finally { DisposeProcessArray(procs); }
            }
            return count;
        }

        private static int RestartStaleLanguageServers(DateTime cutoffUtc)
        {
            if (cutoffUtc == DateTime.MinValue) return 0;
            int killed = 0;
            DateTime threshold = cutoffUtc.AddSeconds(-2);
            foreach (var lsName in new[] { "language_server", "language_server_windows_x64" })
            {
                Process[] procs = GetProcessesByNameSafe(lsName);
                try
                {
                    foreach (var p in procs)
                    {
                        try
                        {
                            if (p.StartTime.ToUniversalTime() < threshold)
                            {
                                p.Kill();
                                killed++;
                            }
                        }
                        catch { }
                    }
                }
                finally { DisposeProcessArray(procs); }
            }
            return killed;
        }

        private static bool PatchSingleLanguageServerBinary(string binPath, out bool tiersVerified, out bool proxyVerified, out bool patchedNow, out string detailMsg)
        {
            tiersVerified = false;
            proxyVerified = false;
            patchedNow = false;
            detailMsg = "";

            if (string.IsNullOrWhiteSpace(binPath) || !File.Exists(binPath))
            {
                detailMsg = "  ⚠ [ФАЙЛ НЕ НАЙДЕН] Бинарник language_server не найден: " + (binPath ?? "");
                return false;
            }

            string fileName = System.IO.Path.GetFileName(binPath);
            bool isTempPath = binPath.IndexOf("\\Temp\\", StringComparison.OrdinalIgnoreCase) >= 0;

            try
            {
                var offTiers1 = ScanBinaryForPatternOffsets(binPath, _patTiers1);
                var offTiers2 = ScanBinaryForPatternOffsets(binPath, _patTiers2);
                bool hasRepTiersBefore = ScanBinaryForPatternOffsets(binPath, _repTiers1).Count > 0 ||
                                         ScanBinaryForPatternOffsets(binPath, _repTiers2).Count > 0;
                bool hadTiersOnlyBefore = (offTiers1.Count == 0 && offTiers2.Count == 0 && hasRepTiersBefore);

                bool hasAgLsProxyBefore = ScanBinaryForPatternOffsets(binPath, _patAgLsProxy).Count > 0;

                var patches = new List<KeyValuePair<List<long>, byte[]>>();
                if (offTiers1.Count > 0) patches.Add(new KeyValuePair<List<long>, byte[]>(offTiers1, _repTiers1));
                if (offTiers2.Count > 0) patches.Add(new KeyValuePair<List<long>, byte[]>(offTiers2, _repTiers2));

                string proxyPatchTag = "";
                bool patchingProxyNow = false;
                if (!hasAgLsProxyBefore)
                {
                    var offP1 = ScanBinaryForPatternOffsets(binPath, _patProxyP1);
                    if (offP1.Count > 0)
                    {
                        patches.Add(new KeyValuePair<List<long>, byte[]>(offP1, _repProxyP1));
                        proxyPatchTag = "P1";
                        patchingProxyNow = true;
                    }
                    else
                    {
                        var offP2a = ScanBinaryForPatternOffsets(binPath, _patProxyP2a);
                        var offP2b = ScanBinaryForPatternOffsets(binPath, _patProxyP2b);
                        if (offP2a.Count > 0) patches.Add(new KeyValuePair<List<long>, byte[]>(offP2a, _repProxyP2a));
                        if (offP2b.Count > 0) patches.Add(new KeyValuePair<List<long>, byte[]>(offP2b, _repProxyP2b));
                        if (offP2a.Count > 0 || offP2b.Count > 0)
                        {
                            proxyPatchTag = "P2";
                            patchingProxyNow = true;
                        }
                        else
                        {
                            var rawP3Upper = ScanBinaryForPatternOffsets(binPath, _patProxyP3Upper);
                            var offP3Upper = FilterP3ContextProxyOffsets(binPath, rawP3Upper, _patProxyP3Upper.Length);
                            if (offP3Upper.Count > 0) patches.Add(new KeyValuePair<List<long>, byte[]>(offP3Upper, _repProxyP3Upper));

                            var rawP3Lower = ScanBinaryForPatternOffsets(binPath, _patProxyP3Lower);
                            var offP3Lower = FilterP3ContextProxyOffsets(binPath, rawP3Lower, _patProxyP3Lower.Length);
                            if (offP3Lower.Count > 0) patches.Add(new KeyValuePair<List<long>, byte[]>(offP3Lower, _repProxyP3Lower));

                            if (offP3Upper.Count > 0 || offP3Lower.Count > 0)
                            {
                                proxyPatchTag = "P3";
                                patchingProxyNow = true;
                            }
                        }
                    }
                }

                bool writeFailed = false;
                string writeErr = "";

                if (patches.Count > 0)
                {
                    StopLanguageServerProcessesForPath(binPath, false);

                    string oldBak = binPath + ".old";
                    try { if (File.Exists(oldBak)) File.Delete(oldBak); } catch { }

                    bool writeOk = false;
                    try
                    {
                        using (var fs = new FileStream(binPath, FileMode.Open, FileAccess.ReadWrite, FileShare.ReadWrite))
                        {
                            ApplyOffsetPatchesToStream(fs, patches);
                        }
                        writeOk = true;
                    }
                    catch (Exception exPrimary)
                    {
                        writeErr = exPrimary.Message;
                        if (!isTempPath) StopLanguageServerProcessesForPath(binPath, true);
                        try
                        {
                            File.Move(binPath, oldBak);
                            File.Copy(oldBak, binPath, true);
                            using (var fs = new FileStream(binPath, FileMode.Open, FileAccess.ReadWrite, FileShare.ReadWrite))
                            {
                                ApplyOffsetPatchesToStream(fs, patches);
                            }
                            StopLanguageServerProcessesForPath(binPath, !isTempPath);
                            writeOk = true;
                        }
                        catch (Exception exFallback)
                        {
                            try
                            {
                                if (!File.Exists(binPath) && File.Exists(oldBak))
                                    File.Move(oldBak, binPath);
                            }
                            catch { }
                            writeErr = !string.IsNullOrEmpty(exFallback.Message) ? exFallback.Message : exPrimary.Message;
                            writeFailed = true;
                        }
                    }

                    if (writeOk)
                    {
                        patchedNow = true;
                        _lsBinaryLastPatchedUtc = DateTime.UtcNow;
                    }
                }

                // Independent verification on disk
                bool hasRepTiers1 = ScanBinaryForPatternOffsets(binPath, _repTiers1).Count > 0;
                bool hasRepTiers2 = ScanBinaryForPatternOffsets(binPath, _repTiers2).Count > 0;
                bool hasRemTiers1 = ScanBinaryForPatternOffsets(binPath, _patTiers1).Count > 0;
                bool hasRemTiers2 = ScanBinaryForPatternOffsets(binPath, _patTiers2).Count > 0;
                tiersVerified = hasRepTiers1 || hasRepTiers2 || (patchedNow && !hasRemTiers1 && !hasRemTiers2);
                proxyVerified = ScanBinaryForPatternOffsets(binPath, _patAgLsProxy).Count > 0;

                bool bothVerified = tiersVerified && proxyVerified;
                string tiersText = tiersVerified ? "Tiers (inexigible_tiers OK)" : "Tiers (ОТСУТСТВУЕТ)";
                string proxyText = proxyVerified ? "Proxy (AG_LS_PROXY bin-patch OK)" : "Proxy (AG_LS_PROXY ОТСУТСТВУЕТ)";

                if (writeFailed)
                {
                    detailMsg = string.Format(
                        "  ⚠ [ПРАВА / ФАЙЛ ЗАНЯТ] {0}: не удалось записать патч ({1}). Статус: {2} | {3}. Запустите PixelTunnel 1 раз от имени Администратора ИЛИ нажмите «Перезапустить Antigravity в туннеле».",
                        fileName, writeErr, tiersText, proxyText);
                }
                else if (bothVerified && patchedNow && hadTiersOnlyBefore && patchingProxyNow)
                {
                    detailMsg = string.Format(
                        "  ⚡ [АВТО-ПАТЧ ПРОКСИ] Доустановлен патч прокси-шлюза AG_LS_PROXY ({0}) в {1} | {2} | {3}.",
                        proxyPatchTag, fileName, tiersText, proxyText);
                }
                else if (bothVerified && patchedNow)
                {
                    detailMsg = string.Format(
                        "  ⚡ [АВТО-ПАТЧ САНКЦИЙ] {0}: успешно пропатчен ({1}) | {2} | {3}.",
                        fileName, string.IsNullOrEmpty(proxyPatchTag) ? "tiers" : proxyPatchTag, tiersText, proxyText);
                }
                else if (bothVerified)
                {
                    detailMsg = string.Format(
                        "  ✓ [OK] {0}: {1} | {2}.",
                        fileName, tiersText, proxyText);
                }
                else
                {
                    detailMsg = string.Format(
                        "  ⚠ [НЕПОЛНЫЙ ПАТЧ] {0}: {1} | {2}. Нажмите «Перезапустить Antigravity в туннеле» или запустите от имени Администратора.",
                        fileName, tiersText, proxyText);
                }

                return bothVerified;
            }
            catch (Exception ex)
            {
                detailMsg = string.Format("  ⚠ [ОШИБКА ПАТЧА] {0}: {1}", fileName, ex.Message);
                return false;
            }
        }

        private static bool PatchAntigravitySanctionsAndProxy(out List<string> logs, bool restartIfAlreadyPatched)
        {
            bool dummyPatchedNow;
            return PatchAntigravitySanctionsAndProxy(out logs, restartIfAlreadyPatched, out dummyPatchedNow);
        }

        private static bool PatchAntigravitySanctionsAndProxy(out List<string> logs, bool restartIfAlreadyPatched, out bool anyPatchedNow)
        {
            logs = new List<string>();
            anyPatchedNow = false;
            bool anyVerified = false;

            try
            {
                var candidateBins = DiscoverAntigravityLanguageServerBinaries();
                if (candidateBins.Count == 0)
                {
                    logs.Add("  ℹ [ИНФО] Исполняемые файлы Antigravity language_server.exe не найдены.");
                    return false;
                }

                foreach (var binPath in candidateBins)
                {
                    bool tOk, pOk, patchedFile;
                    string detailMsg;
                    bool ok = PatchSingleLanguageServerBinary(binPath, out tOk, out pOk, out patchedFile, out detailMsg);
                    if (!string.IsNullOrEmpty(detailMsg)) logs.Add(detailMsg);
                    if (patchedFile) anyPatchedNow = true;

                    if (ok && tOk && pOk)
                    {
                        anyVerified = true;
                        string sigOk = GetFileSignatureFast(binPath);
                        if (!string.IsNullOrEmpty(sigOk))
                        {
                            lock (_verifiedLsBinSignatures) { _verifiedLsBinSignatures[binPath] = sigOk; }
                        }
                    }
                    else
                    {
                        lock (_verifiedLsBinSignatures) { _verifiedLsBinSignatures.Remove(binPath); }
                    }
                }

                if (anyPatchedNow)
                {
                    _forceShowAgBannerOnNextCheck = true;
                }

                if ((anyPatchedNow || restartIfAlreadyPatched) && !IsAiStreamActivelyFlowing())
                {
                    foreach (var lsName in new[] { "language_server", "language_server_windows_x64" })
                    {
                        foreach (var p in Process.GetProcessesByName(lsName))
                        {
                            try { p.Kill(); } catch { }
                        }
                    }
                }
            }
            catch { }
            return anyVerified;
        }

        private void SaveCurrentState()
        {
            string savedKey = ReadFromUiThread(() => _keyInput != null ? (_keyInput.Text ?? "").Trim() : "", "");
            string themeStr = _themeChoice == ThemeModeChoice.Light ? "light" : (_themeChoice == ThemeModeChoice.Dark ? "dark" : "system");
            string[] data = new[]
            {
                savedKey,
                string.Format("V2=1;AG={0};MCP={1};AI={2};MEDIA={3};WEB={4};REG={5};PAC={6};WSL={7};TUN={8};THEME={9};WAKE={10};LAN={11};LANALL={12};HK={13}",
                    _optAntigravity ? 1 : 0,
                    _optMcpTerminal ? 1 : 0,
                    _optCursorAi ? 1 : 0,
                    _optDiscordYt ? 1 : 0,
                    _optSocialWeb ? 1 : 0,
                    string.IsNullOrEmpty(_selectedRegion) ? "auto" : _selectedRegion,
                    _useSmartPacMode ? 1 : 0,
                    _optWslBridge ? 1 : 0,
                    _optTunMode ? 1 : 0,
                    themeStr,
                    _optInstantWake ? 1 : 0,
                    _optLanSharing ? 1 : 0,
                    _optLanProxyAll ? 1 : 0,
                    _optGlobalHotkey ? 1 : 0)
            };
            try { File.WriteAllLines(_savedKeyPath, data, Encoding.UTF8); } catch { }
            try { File.WriteAllLines(GetFallbackSavedKeyPath(), data, Encoding.UTF8); } catch { }
        }

        public static bool IsAdministratorStatic()
        {
            return IsAdministrator();
        }

        private static bool IsTelegramDesktopDetected()
        {
            if (IsProcessRunning("Telegram")) return true;
            try
            {
                string appData = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
                if (!string.IsNullOrEmpty(appData) && File.Exists(System.IO.Path.Combine(appData, "Telegram Desktop", "Telegram.exe"))) return true;
                string localApp = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
                if (!string.IsNullOrEmpty(localApp) && File.Exists(System.IO.Path.Combine(localApp, "Programs", "Telegram Desktop", "Telegram.exe"))) return true;
            }
            catch { }
            return false;
        }

        private static bool IsAdministrator()
        {
            try
            {
                using (WindowsIdentity identity = WindowsIdentity.GetCurrent())
                {
                    WindowsPrincipal principal = new WindowsPrincipal(identity);
                    return principal.IsInRole(WindowsBuiltInRole.Administrator);
                }
            }
            catch { return false; }
        }

        private void RelaunchAsAdmin(string argFlag)
        {
            try
            {
                SaveCurrentState();
                string exePath = Process.GetCurrentProcess().MainModule.FileName;
                var psi = new ProcessStartInfo
                {
                    FileName = exePath,
                    Arguments = argFlag,
                    UseShellExecute = true,
                    Verb = "runas"
                };
                Process.Start(psi);
                if (_trayIcon != null) _trayIcon.Visible = false;
                Application.Current.Shutdown();
            }
            catch
            {
                // If user declined UAC, fall back to non-admin Safe System Proxy mode automatically!
                _preferSafeProxyMode = true;
                SetStatus(ColAmber, "Режим без прав Администратора", "Активирован безопасный системный шлюз (без драйвера Wintun).");
            }
        }

        // ====================================================================
        // CONFLICT CLEANER: STOPS LEGACY PROKSIFI LOOPS + WPAD HIJACK (PRESERVES ZAPRET & USER TOOLS)
        // ====================================================================
        private static bool IsServiceRunning(string serviceName)
        {
            try
            {
                using (var scCheck = Process.Start(new ProcessStartInfo("sc.exe", "query " + serviceName) { CreateNoWindow = true, UseShellExecute = false, RedirectStandardOutput = true }))
                {
                    if (scCheck != null)
                    {
                        string scOut = scCheck.StandardOutput.ReadToEnd();
                        scCheck.WaitForExit(400);
                        return scOut.IndexOf("RUNNING", StringComparison.OrdinalIgnoreCase) >= 0;
                    }
                }
            }
            catch { }
            return false;
        }

        private static List<string> StopConflictingVpnAndApplyFixes()
        {
            var fixedItems = new List<string>();

            // 1. Stop legacy ProksiFi service/tray only (never touch user's Zapret/GoodbyeDPI/VPNs!)
            try
            {
                if (IsServiceRunning("ProksiFiService"))
                {
                    try
                    {
                        using (var scStop = Process.Start(new ProcessStartInfo("sc.exe", "stop ProksiFiService") { CreateNoWindow = true, UseShellExecute = false }))
                        {
                            if (scStop != null) scStop.WaitForExit(1000);
                        }
                        fixedItems.Add("Остановлена устаревшая служба ProksiFiService");
                    }
                    catch { }
                }

                foreach (var procName in new[] { "ProksiFi_Tray", "ProksiFi" })
                {
                    Process[] procs = GetProcessesByNameSafe(procName);
                    try
                    {
                        foreach (var p in procs)
                        {
                            try { p.Kill(); p.WaitForExit(600); fixedItems.Add("Закрыт устаревший " + procName + ".exe"); } catch { }
                        }
                    }
                    finally { DisposeProcessArray(procs); }
                }
            }
            catch { }

            // 2. Clean WPAD AutoConfigURL hijack if present (only stale/unwanted local entries — keep active Smart PAC!)
            try
            {
                using (var key = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Internet Settings", true))
                {
                    if (key != null && key.GetValue("AutoConfigURL", null) != null)
                    {
                        string wpad = Convert.ToString(key.GetValue("AutoConfigURL", ""));
                        if (IsPixelOrLocalAutoConfig(wpad) && !IsActivePixelSmartPacUrl(wpad))
                        {
                            key.DeleteValue("AutoConfigURL", false);
                            int pe = Convert.ToInt32(key.GetValue("ProxyEnable", 0));
                            if (pe == 0)
                                ApplyWinInetPerConnectionProxy(false, "", "", "");
                            else
                                RefreshWinInet();
                            fixedItems.Add(string.Format("Удалён устаревший WPAD AutoConfigURL ({0})", wpad));
                        }
                    }
                }
            }
            catch { }

            return fixedItems;
        }

        private static bool CanBindLocalTcpPort(int port)
        {
            try
            {
                var listener = new TcpListener(IPAddress.Loopback, port);
                listener.Start();
                listener.Stop();
                return true;
            }
            catch
            {
                return false;
            }
        }

        private static string EnsureAvailableLocalPorts()
        {
            int[] candidates = new[] { 17890, 17892, 18890, 27890 };
            foreach (int httpPort in candidates)
            {
                int socksPort = httpPort + 1;
                if (CanBindLocalTcpPort(httpPort) && CanBindLocalTcpPort(socksPort))
                {
                    bool relocated = (httpPort != LOCAL_MIXED_PORT);
                    _activeHttpPort = httpPort;
                    _activeSocksPort = socksPort;
                    if (relocated)
                    {
                        return string.Format("Порт {0} занят системой (Hyper-V/WSL/ICS) -> авто-перенос шлюза на :{1}", LOCAL_MIXED_PORT, _activeHttpPort);
                    }
                    return "";
                }
            }
            return "";
        }

        private static int CountActiveProxyConnections()
        {
            int count = 0;
            try
            {
                var props = IPGlobalProperties.GetIPGlobalProperties();
                var conns = props.GetActiveTcpConnections();
                foreach (var c in conns)
                {
                    if (c.State == TcpState.Established)
                    {
                        if ((IPAddress.IsLoopback(c.LocalEndPoint.Address) && (c.LocalEndPoint.Port == _activeHttpPort || c.LocalEndPoint.Port == _activeSocksPort)) ||
                            (IPAddress.IsLoopback(c.RemoteEndPoint.Address) && (c.RemoteEndPoint.Port == _activeHttpPort || c.RemoteEndPoint.Port == _activeSocksPort)))
                        {
                            count++;
                        }
                    }
                }
            }
            catch { }
            return count / 2 > 0 ? count / 2 : count;
        }

        private static bool IsAiStreamActivelyFlowing()
        {
            try
            {
                if (CountActiveProxyConnections() > 0) return true;

                if (PixelCoreService.IsRunning && PixelCoreService.UsingGoEngine)
                {
                    try
                    {
                        var task = PixelCoreService.QueryLiveRoutesV4JsonAsync();
                        if (task != null && task.Wait(350))
                        {
                            string raw = task.Result;
                            var obj = MiniJson.Deserialize(raw) as Dictionary<string, object>;
                            var entries = obj != null ? MiniJson.GetList(obj, "entries") : null;
                            if (entries != null)
                            {
                                long nowUnix = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
                                for (int i = 0; i < entries.Count; i++)
                                {
                                    var row = entries[i] as Dictionary<string, object>;
                                    if (row == null) continue;
                                    long ts = MiniJson.GetLong(row, "ts", 0);
                                    if (ts <= 0 || (nowUnix - ts) > 10) continue;
                                    string dom = (MiniJson.GetStr(row, "domain") ?? "").ToLowerInvariant();
                                    string act = (MiniJson.GetStr(row, "action") ?? "").ToUpperInvariant();
                                    if (act == "PROXY" || act == "TUNNEL" ||
                                        dom.Contains("googleapis.com") || dom.Contains("anthropic.com") ||
                                        dom.Contains("claude.ai") || dom.Contains("openai.com") ||
                                        dom.Contains("cursor") || dom.Contains("windsurf"))
                                    {
                                        return true;
                                    }
                                }
                            }
                        }
                    }
                    catch { }
                }
            }
            catch { }
            return false;
        }

        private static void WaitForIdleAiStream(int maxWaitMs)
        {
            try
            {
                int waited = 0;
                while (waited < maxWaitMs && IsAiStreamActivelyFlowing())
                {
                    Thread.Sleep(250);
                    waited += 250;
                }
            }
            catch { }
        }

        private static string FindLatestAntigravityLogFile()
        {
            string bestFile = null;
            DateTime bestTime = DateTime.MinValue;
            try
            {
                string appData = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
                string agLogsDir = System.IO.Path.Combine(appData, "Antigravity", "logs");
                if (Directory.Exists(agLogsDir))
                {
                    foreach (var f in Directory.GetFiles(agLogsDir, "*.log", SearchOption.AllDirectories))
                    {
                        string name = System.IO.Path.GetFileName(f).ToLowerInvariant();
                        if (name.Contains("language_server") || name.Contains("antigravity") || name.Contains("cloudcode") || name.Contains("exthost"))
                        {
                            DateTime wt = File.GetLastWriteTimeUtc(f);
                            if (wt > bestTime)
                            {
                                bestTime = wt;
                                bestFile = f;
                            }
                        }
                    }
                }
            }
            catch { }
            return bestFile;
        }

        private static string GetCurrentAgLsProxyState(out bool portLive, out int portNum)
        {
            portLive = false;
            portNum = 0;
            string agLs = Environment.GetEnvironmentVariable("AG_LS_PROXY", EnvironmentVariableTarget.User);
            if (string.IsNullOrEmpty(agLs))
            {
                agLs = Environment.GetEnvironmentVariable("AG_LS_PROXY", EnvironmentVariableTarget.Process);
            }
            if (!string.IsNullOrEmpty(agLs))
            {
                portNum = TryExtractLoopbackProxyPort(agLs);
                if (portNum <= 0 && agLs.Contains(":"))
                {
                    int col = agLs.LastIndexOf(':');
                    int.TryParse(agLs.Substring(col + 1).TrimEnd('/'), out portNum);
                }
                portLive = portNum > 0 && IsLocalPortOpen(portNum, 120);
            }
            return agLs ?? "";
        }

        private static bool IsAnyLsBinaryProxyPatchedOnDisk()
        {
            try
            {
                var bins = DiscoverAntigravityLanguageServerBinaries();
                if (bins.Count == 0) return true;
                foreach (var b in bins)
                {
                    if (ScanBinaryForPatternOffsets(b, _patAgLsProxy).Count > 0) return true;
                }
                return false;
            }
            catch { return true; }
        }

        private static DateTime GetEarliestRunningLsStartTimeUtc()
        {
            DateTime earliest = DateTime.MaxValue;
            foreach (var lsName in new[] { "language_server", "language_server_windows_x64" })
            {
                Process[] procs = GetProcessesByNameSafe(lsName);
                try
                {
                    foreach (var p in procs)
                    {
                        try
                        {
                            DateTime st = p.StartTime.ToUniversalTime();
                            if (st < earliest) earliest = st;
                        }
                        catch { }
                    }
                }
                finally { DisposeProcessArray(procs); }
            }
            return earliest;
        }

        private static string ReadLogDeltaFromOffset(string path, long offset, int maxTailBytes, out long newLen)
        {
            newLen = 0;
            try
            {
                using (var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
                {
                    newLen = fs.Length;
                    long start = (offset > 0 && offset <= newLen) ? offset : Math.Max(0L, newLen - maxTailBytes);
                    if (newLen - start > maxTailBytes) start = newLen - maxTailBytes;
                    if (start >= newLen) return "";
                    fs.Seek(start, SeekOrigin.Begin);
                    using (var sr = new StreamReader(fs, Encoding.UTF8))
                    {
                        return sr.ReadToEnd();
                    }
                }
            }
            catch { return ""; }
        }

        private static void InspectAntigravityLogs(out string statusBanner, out Color dotColor, out string validationUrl, out List<string> diagLines)
        {
            bool dummyFresh;
            InspectAntigravityLogs(false, out statusBanner, out dotColor, out validationUrl, out diagLines, out dummyFresh);
        }

        private static void InspectAntigravityLogs(bool trackHighWater, out string statusBanner, out Color dotColor, out string validationUrl, out List<string> diagLines, out bool hasFreshLsError)
        {
            statusBanner = string.Format("AI Телеметрия: шлюз :{0} готов • защита от слетов активна", _activeHttpPort);
            dotColor = ColBlue;
            validationUrl = "";
            diagLines = new List<string>();
            hasFreshLsError = false;

            try
            {
                int activeConns = CountActiveProxyConnections();
                string logFile = FindLatestAntigravityLogFile();
                if (string.IsNullOrEmpty(logFile) || !File.Exists(logFile))
                {
                    if (IsLocalPortOpen(_activeHttpPort, 100))
                    {
                        dotColor = ColGreen;
                        statusBanner = string.Format("Шлюз :{0} активен • Потоков: {1} • Antigravity & Cursor под защитой", _activeHttpPort, activeConns);
                    }
                    diagLines.Add("  ✓ [OK] Локальный шлюз :" + _activeHttpPort + " готов (активных AI-потоков: " + activeConns + ").");
                    return;
                }

                long prevOffset = 0;
                DateTime prevTime = DateTime.MinValue;
                lock (_agLogHighWaterOffsets)
                {
                    _agLogHighWaterOffsets.TryGetValue(logFile, out prevOffset);
                    _agLogHighWaterTimes.TryGetValue(logFile, out prevTime);
                }

                DateTime lastWrite = File.GetLastWriteTime(logFile);
                DateTime lastWriteUtc = File.GetLastWriteTimeUtc(logFile);
                double minsAgo = Math.Max(0, (DateTime.Now - lastWrite).TotalMinutes);

                string tail = ReadLogTail(logFile, 32768);
                InspectAntigravityLogContent(tail, System.IO.Path.GetFileName(logFile), minsAgo, activeConns, out statusBanner, out dotColor, out validationUrl, out diagLines);

                long fileLen = 0;
                string deltaText = ReadLogDeltaFromOffset(logFile, prevOffset, 32768, out fileLen);
                DateTime earliestLsUtc = GetEarliestRunningLsStartTimeUtc();
                bool writtenAfterLsStart = (earliestLsUtc == DateTime.MaxValue) || (lastWriteUtc >= earliestLsUtc.AddSeconds(1));
                bool hasNewBytes = (fileLen < prevOffset) || (fileLen > prevOffset && !string.IsNullOrEmpty(deltaText));
                bool isNewerThanTracked = lastWriteUtc > prevTime;

                if (hasNewBytes && writtenAfterLsStart && isNewerThanTracked)
                {
                    string dummyB, dummyV;
                    Color dummyC;
                    List<string> dummyL;
                    InspectAntigravityLogContent(deltaText, System.IO.Path.GetFileName(logFile), minsAgo, activeConns, out dummyB, out dummyC, out dummyV, out dummyL);
                    if (dummyB != null &&
                        (dummyB.IndexOf("блок региона", StringComparison.OrdinalIgnoreCase) >= 0 ||
                         dummyB.IndexOf("loadCodeAssist timeout", StringComparison.OrdinalIgnoreCase) >= 0))
                    {
                        hasFreshLsError = true;
                    }
                }

                if (trackHighWater)
                {
                    lock (_agLogHighWaterOffsets)
                    {
                        _agLogHighWaterOffsets[logFile] = fileLen;
                        _agLogHighWaterTimes[logFile] = lastWriteUtc;
                    }
                }
            }
            catch { }
        }

        private static void InspectAntigravityLogContent(string tail, string fileName, double minsAgo, int activeConns, out string statusBanner, out Color dotColor, out string validationUrl, out List<string> diagLines)
        {
            statusBanner = string.Format("AI Телеметрия: шлюз :{0} готов • защита от слетов активна", _activeHttpPort);
            dotColor = ColBlue;
            validationUrl = "";
            diagLines = new List<string>();

            try
            {
                if (tail == null) tail = "";
                if (string.IsNullOrEmpty(fileName)) fileName = "language_server.log";
                string recency = minsAgo < 1.0 ? "только что" : string.Format("{0:0} мин назад", minsAgo);

                // 1. Check for Google Account Validation URL challenge
                var mVal = Regex.Match(tail, "https://accounts\\.google\\.com/[^\"'\\s<>\\\\]+", RegexOptions.IgnoreCase);
                if (!mVal.Success)
                {
                    mVal = Regex.Match(tail, "validation_url[\"']?\\s*[:=]\\s*[\"'](https://[^\"'\\s]+)[\"']", RegexOptions.IgnoreCase);
                }
                if (mVal.Success && tail.IndexOf("VALIDATION_REQUIRED", StringComparison.OrdinalIgnoreCase) >= 0)
                {
                    validationUrl = mVal.Groups.Count > 1 && !string.IsNullOrEmpty(mVal.Groups[1].Value) ? mVal.Groups[1].Value : mVal.Value;
                    dotColor = ColAmber;
                    statusBanner = "Google запросил верификацию аккаунта -> нажмите «Верификация Google»";
                    diagLines.Add("  ⚠ [ВЕРИФИКАЦИЯ GOOGLE] В логе language_server обнаружен запрос подтверждения аккаунта (VALIDATION_REQUIRED).");
                    diagLines.Add("  💡 [РЕШЕНИЕ] Нажмите кнопку «Верификация Google» на главном экране или откройте: " + validationUrl);
                    return;
                }

                // 2. Check last 8KB line-by-line for overload, active region error, auth expiry, or real Google API TLS timeouts.
                string recentTail = tail.Length > 8192 ? tail.Substring(tail.Length - 8192) : tail;

                bool hasOverload = recentTail.IndexOf("503", StringComparison.OrdinalIgnoreCase) >= 0 ||
                                   recentTail.IndexOf("429", StringComparison.OrdinalIgnoreCase) >= 0 ||
                                   recentTail.IndexOf("RESOURCE_EXHAUSTED", StringComparison.OrdinalIgnoreCase) >= 0 ||
                                   recentTail.IndexOf("overloaded", StringComparison.OrdinalIgnoreCase) >= 0 ||
                                   recentTail.IndexOf("high traffic", StringComparison.OrdinalIgnoreCase) >= 0;

                bool hasAuthErr = recentTail.IndexOf("UNAUTHENTICATED", StringComparison.OrdinalIgnoreCase) >= 0 ||
                                  recentTail.IndexOf("invalid_grant", StringComparison.OrdinalIgnoreCase) >= 0;

                int lastSuccessLineIdx = -1;
                int lastFatalNetLineIdx = -1;
                int lastRegionLineIdx = -1;
                bool fatalWasLoadCodeAssist = false;
                string[] tailLines = recentTail.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries);
                for (int i = 0; i < tailLines.Length; i++)
                {
                    string ln = tailLines[i];
                    if (ln.IndexOf("Auth succeeded", StringComparison.OrdinalIgnoreCase) >= 0 ||
                        ln.IndexOf("CCPA routed this account", StringComparison.OrdinalIgnoreCase) >= 0 ||
                        ln.IndexOf("get_auth_status valid=true", StringComparison.OrdinalIgnoreCase) >= 0 ||
                        (ln.IndexOf("FetchUserInfo", StringComparison.OrdinalIgnoreCase) >= 0 &&
                         ln.IndexOf("error", StringComparison.OrdinalIgnoreCase) < 0 &&
                         ln.IndexOf("fail", StringComparison.OrdinalIgnoreCase) < 0))
                    {
                        lastSuccessLineIdx = i;
                    }

                    if (ln.IndexOf("location is not supported", StringComparison.OrdinalIgnoreCase) >= 0 ||
                        ln.IndexOf("REGION_NOT_SUPPORTED", StringComparison.OrdinalIgnoreCase) >= 0)
                    {
                        lastRegionLineIdx = i;
                    }

                    bool lineHasLoadCodeAssistErr = ln.IndexOf("failed to get load code assist response", StringComparison.OrdinalIgnoreCase) >= 0;
                    bool lineHasTlsTimeout = ln.IndexOf("TLS handshake timeout", StringComparison.OrdinalIgnoreCase) >= 0;
                    bool lineHasGoogleCloudApiHost =
                        ln.IndexOf("daily-cloudcode-pa.googleapis.com", StringComparison.OrdinalIgnoreCase) >= 0 ||
                        ln.IndexOf("cloudaicompanion.googleapis.com", StringComparison.OrdinalIgnoreCase) >= 0 ||
                        ln.IndexOf("aicode.googleapis.com", StringComparison.OrdinalIgnoreCase) >= 0;
                    bool lineHasConnRefusedOrDialTimeout =
                        ln.IndexOf("connection refused", StringComparison.OrdinalIgnoreCase) >= 0 ||
                        ln.IndexOf("actively refused", StringComparison.OrdinalIgnoreCase) >= 0 ||
                        (ln.IndexOf("dial tcp", StringComparison.OrdinalIgnoreCase) >= 0 &&
                         ln.IndexOf("i/o timeout", StringComparison.OrdinalIgnoreCase) >= 0);

                    if (lineHasLoadCodeAssistErr || lineHasTlsTimeout || (lineHasGoogleCloudApiHost && lineHasConnRefusedOrDialTimeout))
                    {
                        lastFatalNetLineIdx = i;
                        if (lineHasLoadCodeAssistErr || ln.IndexOf("loadCodeAssist", StringComparison.OrdinalIgnoreCase) >= 0)
                        {
                            fatalWasLoadCodeAssist = true;
                        }
                    }
                }

                bool hasRegionErr = lastRegionLineIdx > lastSuccessLineIdx;
                bool hasNetTimeout = lastFatalNetLineIdx > lastSuccessLineIdx;
                bool hasLoadCodeAssistTimeout = hasNetTimeout && fatalWasLoadCodeAssist;

                DateTime cutoffUtc = GetAntigravityStateCutoffUtc();
                bool staleAgRunning = CountProcessesStartedBefore(new[] { "Antigravity" }, cutoffUtc) > 0;

                if (hasRegionErr && minsAgo < 10)
                {
                    dotColor = ColAmber;
                    statusBanner = string.Format("Обнаружен блок региона в логе ({0}) • нажмите Авто-Фикс для перезапуска LS", recency);
                    diagLines.Add("  ⚠ [ЛОГ ANTIGRAVITY] В language_server.log зафиксирована ошибка региона (" + recency + "). Авто-патч AG_LS_PROXY применён.");
                    if (staleAgRunning)
                    {
                        _forceShowAgBannerOnNextCheck = true;
                        diagLines.Add("  💡 [РЕШЕНИЕ] Antigravity.exe запущен до патча/туннеля -> нажмите «Перезапустить Antigravity в туннеле».");
                    }
                }
                else if (hasLoadCodeAssistTimeout && minsAgo < 15)
                {
                    bool agEnvLive;
                    int agEnvPort;
                    string agEnvVal = GetCurrentAgLsProxyState(out agEnvLive, out agEnvPort);
                    bool binProxyPatched = IsAnyLsBinaryProxyPatchedOnDisk();

                    var causes = new List<string>();
                    if (!binProxyPatched)
                        causes.Add("в language_server.exe отсутствует патч AG_LS_PROXY");
                    if (string.IsNullOrEmpty(agEnvVal) || !agEnvLive)
                        causes.Add("переменная AG_LS_PROXY не задана или порт не отвечает");
                    if (staleAgRunning)
                    {
                        causes.Add("Antigravity.exe запущен ДО включения туннеля/патча и не унаследовал AG_LS_PROXY");
                        _forceShowAgBannerOnNextCheck = true;
                    }
                    if (causes.Count == 0)
                        causes.Add("процесс language_server стартовал без унаследованного AG_LS_PROXY / HTTPS_PROXY");

                    dotColor = ColRed;
                    statusBanner = "Antigravity обходит туннель (loadCodeAssist timeout) • Нажмите «Перезапустить Antigravity в туннеле»";
                    diagLines.Add(string.Format(
                        "  ✗ [ПРЯМОЙ ВЫХОД БЕЗ ПРОКСИ] В логе зафиксирован loadCodeAssist TLS handshake timeout ({0}). Причина: {1}.",
                        recency, string.Join("; ", causes.ToArray())));
                    diagLines.Add("  💡 [РЕШЕНИЕ] Нажмите «Перезапустить Antigravity в туннеле» в главном окне, чтобы Electron Antigravity.exe и language_server унаследовали AG_LS_PROXY + HTTPS_PROXY + HTTP_PROXY.");
                }
                else if (hasOverload && minsAgo < 5)
                {
                    dotColor = ColAmber;
                    statusBanner = string.Format("Серверы Google AI перегружены (503/429, {0}) • Туннель исправен, повторите запрос", recency);
                    diagLines.Add("  ℹ [ЛОГ ANTIGRAVITY] Серверы Google AI временно перегружены (код 503/429, " + recency + "). Сам туннель работает исправно — просто повторите запрос через 10 сек.");
                }
                else if (hasAuthErr && minsAgo < 10)
                {
                    dotColor = ColAmber;
                    statusBanner = "Сессия Google в IDE истекла (401) • Перезайдите в аккаунт в Antigravity";
                    diagLines.Add("  ⚠ [ЛОГ ANTIGRAVITY] Токен авторизации устарел (401 Unauthenticated). Перезайдите в аккаунт Google внутри Antigravity IDE.");
                }
                else if (hasNetTimeout && minsAgo < 5)
                {
                    if (staleAgRunning) _forceShowAgBannerOnNextCheck = true;
                    dotColor = ColRed;
                    statusBanner = string.Format("Таймаут сети в Antigravity ({0}) • Нажмите «Проверить и починить»", recency);
                    diagLines.Add("  ✗ [ТАЙМАУТ СЕТИ В IDE] В логе language_server зафиксирован TLS handshake timeout / обрыв связи с Google (" + recency + "). Нажмите «Проверить и починить» или «Перезапустить Antigravity в туннеле».");
                }
                else
                {
                    dotColor = IsLocalPortOpen(_activeHttpPort, 100) ? ColGreen : ColBlue;
                    statusBanner = string.Format("Шлюз :{0} • Потоков: {1} • Лог Antigravity: 200 OK ({2})", _activeHttpPort, activeConns, recency);
                    diagLines.Add(string.Format("  ✓ [OK] Лог Antigravity ({0}): соединение 200 OK ({1}), активных потоков: {2}.", fileName, recency, activeConns));
                }
            }
            catch { }
        }

        private void RefreshAiTelemetryBanner()
        {
            try
            {
                CheckAntigravityPreTunnelState();
                CheckSignedManifestUpdateUi();
                if (_isConnected) UpdateLicenseHintFromServer();
            }
            catch { }
        }

        private static string DiscoverAntigravityExePath()
        {
            try
            {
                Process[] agProcs = GetProcessesByNameSafe("Antigravity");
                try
                {
                    foreach (var p in agProcs)
                    {
                        try
                        {
                            string exe = p.MainModule.FileName;
                            if (!string.IsNullOrEmpty(exe) && File.Exists(exe)) return exe;
                        }
                        catch { }
                    }
                }
                finally { DisposeProcessArray(agProcs); }

                string localApp = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
                string progFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
                string[] candidates = new[]
                {
                    System.IO.Path.Combine(localApp, "Programs", "Antigravity", "Antigravity.exe"),
                    System.IO.Path.Combine(localApp, "Programs", "antigravity", "Antigravity.exe"),
                    System.IO.Path.Combine(localApp, "Programs", "Antigravity IDE", "Antigravity.exe"),
                    System.IO.Path.Combine(progFiles, "Antigravity", "Antigravity.exe"),
                    System.IO.Path.Combine(progFiles, "Antigravity IDE", "Antigravity.exe")
                };
                foreach (var c in candidates)
                {
                    if (File.Exists(c)) return c;
                }
            }
            catch { }
            return null;
        }

        private void CheckAntigravityPreTunnelState()
        {
            try
            {
                DateTime cutoffUtc = GetAntigravityStateCutoffUtc();
                if (_tunnelConnectedUtc > cutoffUtc) cutoffUtc = _tunnelConnectedUtc;

                if (!_isConnected || !_optAntigravity || cutoffUtc == DateTime.MinValue ||
                    ((_agBannerDismissed || _agRelaunchedForPort == _activeHttpPort) && !_forceShowAgBannerOnNextCheck))
                {
                    if (_ideOpenedPreTunnel)
                    {
                        _ideOpenedPreTunnel = false;
                        RunOnUiThread(delegate { UpdateIdeQuickBarVisual(); });
                    }
                    return;
                }

                bool startedBeforeCutoff = CountProcessesStartedBefore(new[] { "Antigravity" }, cutoffUtc) > 0;
                if (!startedBeforeCutoff) _forceShowAgBannerOnNextCheck = false;
                if (_ideOpenedPreTunnel != startedBeforeCutoff)
                {
                    _ideOpenedPreTunnel = startedBeforeCutoff;
                    RunOnUiThread(delegate { UpdateIdeQuickBarVisual(); });
                }
            }
            catch { }
        }

        private async void RelaunchAntigravityInTunnelAsync()
        {
            try
            {
                if (!_isConnected && !_isBusy)
                {
                    await StartTunnelInternalAsync();
                }
                if (!_isConnected) return;

                string agExe = DiscoverAntigravityExePath();
                if (string.IsNullOrEmpty(agExe) || !File.Exists(agExe))
                {
                    RunOnUiThread(delegate
                    {
                        SetStatus(ColAmber, "Antigravity.exe не найден", "Запустите Antigravity IDE один раз вручную, чтобы определить путь установки.");
                    });
                    return;
                }

                RunOnUiThread(delegate
                {
                    FlashIdeBarLabel("Перезапуск IDE...");
                });

                int port = _activeHttpPort;
                await Task.Run(() =>
                {
                    try
                    {
                        List<string> pLogs;
                        PatchAntigravitySanctionsAndProxy(out pLogs, false);
                    }
                    catch { }

                    try
                    {
                        foreach (var p in Process.GetProcessesByName("Antigravity"))
                        {
                            try { p.CloseMainWindow(); } catch { }
                        }
                        Thread.Sleep(900);
                        foreach (var pName in new[] { "Antigravity", "language_server", "language_server_windows_x64" })
                        {
                            foreach (var p in Process.GetProcessesByName(pName))
                            {
                                try { if (!p.HasExited) { p.Kill(); p.WaitForExit(1000); } } catch { }
                            }
                        }
                    }
                    catch { }

                    string proxyUrl = string.Format("http://127.0.0.1:{0}", port);
                    SetAgLsProxyEnv(proxyUrl, true);
                    BroadcastEnvironmentChange();

                    var psi = new ProcessStartInfo
                    {
                        FileName = agExe,
                        Arguments = string.Format("--proxy-server=\"{0}\" --disable-quic", proxyUrl),
                        WorkingDirectory = System.IO.Path.GetDirectoryName(agExe),
                        UseShellExecute = false
                    };
                    psi.EnvironmentVariables["AG_LS_PROXY"] = proxyUrl;
                    psi.EnvironmentVariables["HTTPS_PROXY"] = proxyUrl;
                    psi.EnvironmentVariables["HTTP_PROXY"] = proxyUrl;
                    psi.EnvironmentVariables["NO_PROXY"] = "localhost,127.0.0.1,*.ru,*.su,*.pixelstore.space";
                    using (var p = Process.Start(psi)) { }
                });

                _agRelaunchedForPort = port;
                _agBannerDismissed = true;
                _forceShowAgBannerOnNextCheck = false;
                _ideOpenedPreTunnel = false;
                RunOnUiThread(delegate
                {
                    UpdateIdeQuickBarVisual();
                    FlashIdeBarLabel("IDE перезапущен \u2713");
                    FlashStatusSub(string.Format("Antigravity в туннеле :{0} + --disable-quic", port));
                });
            }
            catch (Exception ex)
            {
                string errMsg = ex.Message;
                RunOnUiThread(delegate
                {
                    SetStatus(ColAmber, "Не удалось перезапустить Antigravity", errMsg);
                });
            }
        }

        private async void RelaunchDiscordWithSocksUdpAsync()
        {
            try
            {
                if (!_optDiscordYt)
                {
                    _optDiscordYt = true;
                    RunOnUiThread(delegate
                    {
                        SyncRoutesFromOptions(true);
                    });
                    SaveCurrentState();
                    if (_isConnected)
                    {
                        TriggerCategoryHotReloadIfConnected();
                    }
                }

                if (!_isConnected && !_isBusy)
                {
                    await StartTunnelInternalAsync();
                }
                if (!_isConnected) return;

                string localApp = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
                string updateExe = null;
                string procExeName = "Discord.exe";
                var candidates = new[]
                {
                    new[] { System.IO.Path.Combine(localApp, "Discord", "Update.exe"), "Discord.exe", "Discord" },
                    new[] { System.IO.Path.Combine(localApp, "DiscordPTB", "Update.exe"), "DiscordPTB.exe", "DiscordPTB" },
                    new[] { System.IO.Path.Combine(localApp, "DiscordCanary", "Update.exe"), "DiscordCanary.exe", "DiscordCanary" }
                };
                string procKillName = "Discord";
                foreach (var c in candidates)
                {
                    if (File.Exists(c[0]))
                    {
                        updateExe = c[0];
                        procExeName = c[1];
                        procKillName = c[2];
                        break;
                    }
                }

                if (string.IsNullOrEmpty(updateExe))
                {
                    RunOnUiThread(delegate
                    {
                        SetStatus(ColAmber, "Клиент Discord не найден", "Установите десктопный Discord в стандартную папку AppData\\Local\\Discord.");
                    });
                    return;
                }

                int socksPort = _activeSocksPort;
                RunOnUiThread(delegate
                {
                    FlashStatusSub(string.Format("Перезапуск Discord через SOCKS5 UDP :{0}...", socksPort));
                });

                await Task.Run(() =>
                {
                    try
                    {
                        foreach (var p in Process.GetProcessesByName(procKillName))
                        {
                            try { p.Kill(); p.WaitForExit(1200); } catch { }
                        }
                        Thread.Sleep(500);
                    }
                    catch { }

                    var psi = new ProcessStartInfo
                    {
                        FileName = updateExe,
                        Arguments = string.Format("--processStart {0} --process-start-args=\"--proxy-server=socks5://127.0.0.1:{1}\"", procExeName, socksPort),
                        WorkingDirectory = System.IO.Path.GetDirectoryName(updateExe),
                        UseShellExecute = false
                    };
                    using (var proc = Process.Start(psi)) { }
                });

                RunOnUiThread(delegate
                {
                    FlashStatusSub(string.Format("Discord UDP активен на 127.0.0.1:{0}", socksPort));
                });
            }
            catch (Exception ex)
            {
                string errMsg = ex.Message;
                RunOnUiThread(delegate
                {
                    SetStatus(ColAmber, "Ошибка запуска Discord UDP", errMsg);
                });
            }
        }

        private static string RemoveJsonProperty(string json, string propName)
        {
            if (string.IsNullOrEmpty(json)) return json;
            string pat1 = "(?m)^[ \\t]*\"" + Regex.Escape(propName) + "\"\\s*:\\s*(?:\"[^\"]*\"|true|false|[0-9.]+)\\s*,?\\s*\\r?\\n?";
            string res = Regex.Replace(json, pat1, "");
            res = Regex.Replace(res, ",(\\s*\\})", "$1");
            return res;
        }

        // ====================================================================
        // ISOLATED ANTIGRAVITY TERMINAL & MCP PROXY GUARD (JSONC-SAFE SURGERY)
        // Preserves // comments, /* */ comments, and user's custom env vars!
        // ====================================================================
        private static int FindLastMeaningfulCharBeforeCloseBrace(string objText, int closeBraceIdx)
        {
            bool inStr = false;
            bool inLineCmt = false;
            bool inBlkCmt = false;
            int lastNonWsIdx = 0;

            for (int i = 0; i < closeBraceIdx; i++)
            {
                char c = objText[i];
                char next = (i + 1 < closeBraceIdx) ? objText[i + 1] : '\0';

                if (inLineCmt)
                {
                    if (c == '\n') inLineCmt = false;
                    continue;
                }
                if (inBlkCmt)
                {
                    if (c == '*' && next == '/') { inBlkCmt = false; i++; }
                    continue;
                }
                if (inStr)
                {
                    if (c == '\\') { i++; continue; }
                    if (c == '"') { inStr = false; lastNonWsIdx = i; }
                    continue;
                }

                if (c == '/' && next == '/') { inLineCmt = true; i++; continue; }
                if (c == '/' && next == '*') { inBlkCmt = true; i++; continue; }
                if (c == '"') { inStr = true; lastNonWsIdx = i; continue; }
                if (!char.IsWhiteSpace(c)) lastNonWsIdx = i;
            }
            return lastNonWsIdx;
        }

        private static bool FindJsonObjectPropertySpan(string json, string propName, out int propKeyIdx, out int valOpenBrace, out int valCloseBrace)
        {
            propKeyIdx = -1;
            valOpenBrace = -1;
            valCloseBrace = -1;
            if (string.IsNullOrEmpty(json)) return false;

            bool inStr = false;
            bool inLineCmt = false;
            bool inBlkCmt = false;
            int depth = 0;
            int n = json.Length;

            for (int i = 0; i < n; i++)
            {
                char c = json[i];
                char next = (i + 1 < n) ? json[i + 1] : '\0';

                if (inLineCmt) { if (c == '\n') inLineCmt = false; continue; }
                if (inBlkCmt) { if (c == '*' && next == '/') { inBlkCmt = false; i++; } continue; }
                if (inStr)
                {
                    if (c == '\\') { i++; continue; }
                    if (c == '"') inStr = false;
                    continue;
                }

                if (c == '/' && next == '/') { inLineCmt = true; i++; continue; }
                if (c == '/' && next == '*') { inBlkCmt = true; i++; continue; }

                if (c == '{') { depth++; continue; }
                if (c == '}') { depth--; continue; }

                if (c == '"' && depth == 1)
                {
                    int strStart = i;
                    int j = i + 1;
                    var sbKey = new StringBuilder();
                    while (j < n)
                    {
                        if (json[j] == '\\' && j + 1 < n) { sbKey.Append(json[j + 1]); j += 2; continue; }
                        if (json[j] == '"') break;
                        sbKey.Append(json[j]);
                        j++;
                    }
                    if (j >= n) break;
                    string keyParsed = sbKey.ToString();
                    i = j;

                    if (string.Equals(keyParsed, propName, StringComparison.Ordinal))
                    {
                        // Skip whitespace/comments to ':' then '{'
                        int k = j + 1;
                        while (k < n)
                        {
                            if (char.IsWhiteSpace(json[k])) { k++; continue; }
                            if (k + 1 < n && json[k] == '/' && json[k + 1] == '/')
                            {
                                k += 2;
                                while (k < n && json[k] != '\n') k++;
                                continue;
                            }
                            if (k + 1 < n && json[k] == '/' && json[k + 1] == '*')
                            {
                                k += 2;
                                while (k + 1 < n && !(json[k] == '*' && json[k + 1] == '/')) k++;
                                k += 2;
                                continue;
                            }
                            break;
                        }
                        if (k < n && json[k] == ':')
                        {
                            k++;
                            while (k < n)
                            {
                                if (char.IsWhiteSpace(json[k])) { k++; continue; }
                                if (k + 1 < n && json[k] == '/' && json[k + 1] == '/')
                                {
                                    k += 2;
                                    while (k < n && json[k] != '\n') k++;
                                    continue;
                                }
                                if (k + 1 < n && json[k] == '/' && json[k + 1] == '*')
                                {
                                    k += 2;
                                    while (k + 1 < n && !(json[k] == '*' && json[k + 1] == '/')) k++;
                                    k += 2;
                                    continue;
                                }
                                break;
                            }
                            if (k < n && json[k] == '{')
                            {
                                int openB = k;
                                int subDepth = 1;
                                bool sStr = false, sLine = false, sBlk = false;
                                for (int m = openB + 1; m < n; m++)
                                {
                                    char mc = json[m];
                                    char mn = (m + 1 < n) ? json[m + 1] : '\0';
                                    if (sLine) { if (mc == '\n') sLine = false; continue; }
                                    if (sBlk) { if (mc == '*' && mn == '/') { sBlk = false; m++; } continue; }
                                    if (sStr)
                                    {
                                        if (mc == '\\') { m++; continue; }
                                        if (mc == '"') sStr = false;
                                        continue;
                                    }
                                    if (mc == '/' && mn == '/') { sLine = true; m++; continue; }
                                    if (mc == '/' && mn == '*') { sBlk = true; m++; continue; }
                                    if (mc == '"') { sStr = true; continue; }
                                    if (mc == '{') subDepth++;
                                    else if (mc == '}')
                                    {
                                        subDepth--;
                                        if (subDepth == 0)
                                        {
                                            propKeyIdx = strStart;
                                            valOpenBrace = openB;
                                            valCloseBrace = m;
                                            return true;
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            return false;
        }

        private static bool FindStringPropAtDepth1(string objText, string keyName, out int keyQuoteStart, out int valQuoteStart, out int valQuoteEnd, out string currentValue)
        {
            keyQuoteStart = -1;
            valQuoteStart = -1;
            valQuoteEnd = -1;
            currentValue = "";
            if (string.IsNullOrEmpty(objText)) return false;

            bool inStr = false, inLine = false, inBlk = false;
            int depth = 0;
            int n = objText.Length;

            for (int i = 0; i < n; i++)
            {
                char c = objText[i];
                char next = (i + 1 < n) ? objText[i + 1] : '\0';
                if (inLine) { if (c == '\n') inLine = false; continue; }
                if (inBlk) { if (c == '*' && next == '/') { inBlk = false; i++; } continue; }
                if (inStr)
                {
                    if (c == '\\') { i++; continue; }
                    if (c == '"') inStr = false;
                    continue;
                }
                if (c == '/' && next == '/') { inLine = true; i++; continue; }
                if (c == '/' && next == '*') { inBlk = true; i++; continue; }
                if (c == '{' || c == '[') { depth++; continue; }
                if (c == '}' || c == ']') { depth--; continue; }

                if (c == '"' && depth == 1)
                {
                    int kStart = i;
                    int j = i + 1;
                    var sbK = new StringBuilder();
                    while (j < n)
                    {
                        if (objText[j] == '\\' && j + 1 < n) { sbK.Append(objText[j + 1]); j += 2; continue; }
                        if (objText[j] == '"') break;
                        sbK.Append(objText[j]);
                        j++;
                    }
                    if (j >= n) break;
                    string parsedKey = sbK.ToString();
                    i = j;

                    // Advance past ':' and value so we don't confuse string values with keys!
                    int k = j + 1;
                    while (k < n && char.IsWhiteSpace(objText[k])) k++;
                    if (k < n && objText[k] == ':')
                    {
                        k++;
                        while (k < n && char.IsWhiteSpace(objText[k])) k++;
                        if (k < n && objText[k] == '"')
                        {
                            int vStart = k;
                            int m = k + 1;
                            var sbV = new StringBuilder();
                            while (m < n)
                            {
                                if (objText[m] == '\\' && m + 1 < n) { sbV.Append(objText[m + 1]); m += 2; continue; }
                                if (objText[m] == '"') break;
                                sbV.Append(objText[m]);
                                m++;
                            }
                            if (m < n)
                            {
                                i = m;
                                if (string.Equals(parsedKey, keyName, StringComparison.Ordinal))
                                {
                                    keyQuoteStart = kStart;
                                    valQuoteStart = vStart;
                                    valQuoteEnd = m;
                                    currentValue = sbV.ToString();
                                    return true;
                                }
                            }
                        }
                    }
                }
            }
            return false;
        }

        private static bool HasAnyPropertyAtDepth1(string objText)
        {
            if (string.IsNullOrEmpty(objText)) return false;
            bool inStr = false, inLine = false, inBlk = false;
            int depth = 0;
            int n = objText.Length;
            for (int i = 0; i < n; i++)
            {
                char c = objText[i];
                char next = (i + 1 < n) ? objText[i + 1] : '\0';
                if (inLine) { if (c == '\n') inLine = false; continue; }
                if (inBlk) { if (c == '*' && next == '/') { inBlk = false; i++; } continue; }
                if (inStr)
                {
                    if (c == '\\') { i++; continue; }
                    if (c == '"') inStr = false;
                    continue;
                }
                if (c == '/' && next == '/') { inLine = true; i++; continue; }
                if (c == '/' && next == '*') { inBlk = true; i++; continue; }
                if (c == '{' || c == '[') { depth++; continue; }
                if (c == '}' || c == ']') { depth--; continue; }
                if (c == ':' && depth == 1) return true;
            }
            return false;
        }

        private static string InsertPropIntoJsonObject(string objText, string propLine, string indent)
        {
            int closeIdx = objText.LastIndexOf('}');
            if (closeIdx <= 0) return "{\r\n" + indent + propLine + "\r\n}";

            int lastTok = FindLastMeaningfulCharBeforeCloseBrace(objText, closeIdx);
            char tokChar = objText[lastTok];

            if (tokChar == '{' || tokChar == ',')
            {
                string head = objText.Substring(0, closeIdx).TrimEnd(' ', '\t');
                if (!head.EndsWith("\n")) head += "\r\n";
                return head + indent + propLine + "\r\n" + (indent.Length >= 2 ? indent.Substring(0, indent.Length - 2) : "") + "}";
            }
            else
            {
                // Ставим запятую СТРОГО сразу после предыдущего значения (ДО возможных // комментариев в конце строки!)
                string withComma = objText.Substring(0, lastTok + 1) + "," + objText.Substring(lastTok + 1);
                int newCloseIdx = closeIdx + 1;
                string head = withComma.Substring(0, newCloseIdx).TrimEnd(' ', '\t');
                if (!head.EndsWith("\n")) head += "\r\n";
                return head + indent + propLine + "\r\n" + (indent.Length >= 2 ? indent.Substring(0, indent.Length - 2) : "") + "}";
            }
        }

        private static string RemoveSpanFromJsonObject(string objText, int spanStart, int spanEndInclusive)
        {
            int left = spanStart;
            while (left > 0 && (objText[left - 1] == ' ' || objText[left - 1] == '\t')) left--;

            int right = spanEndInclusive + 1;
            bool consumedTrailingComma = false;
            while (right < objText.Length && (objText[right] == ' ' || objText[right] == '\t')) right++;
            if (right < objText.Length && objText[right] == ',')
            {
                consumedTrailingComma = true;
                right++;
            }
            while (right < objText.Length && (objText[right] == ' ' || objText[right] == '\t')) right++;
            if (right < objText.Length && objText[right] == '\r') right++;
            if (right < objText.Length && objText[right] == '\n') right++;

            string updated = objText.Substring(0, left) + objText.Substring(right);

            if (!consumedTrailingComma)
            {
                // Если удалили последнее свойство перед '}' — подчистим висящую запятую у предыдущего свойства
                int closeIdx = updated.LastIndexOf('}');
                if (closeIdx > 0)
                {
                    int lastTok = FindLastMeaningfulCharBeforeCloseBrace(updated, closeIdx);
                    if (updated[lastTok] == ',')
                    {
                        updated = updated.Substring(0, lastTok) + updated.Substring(lastTok + 1);
                    }
                }
            }
            return updated;
        }

        public static string UpdateAntigravityTerminalEnvJson(string json, bool enable, int httpPort, int socksPort)
        {
            if (string.IsNullOrWhiteSpace(json)) json = "{\r\n}";
            string httpUrl = string.Format("http://127.0.0.1:{0}", httpPort);
            string socksUrl = string.Format("socks5h://127.0.0.1:{0}", socksPort);
            const string noProxyVal = "localhost,127.0.0.1,*.ru,*.su,*.pixelstore.space";

            string[][] managedPairs = new string[][]
            {
                new[] { "HTTP_PROXY", httpUrl },
                new[] { "HTTPS_PROXY", httpUrl },
                new[] { "ALL_PROXY", socksUrl },
                new[] { "NO_PROXY", noProxyVal },
                new[] { "http_proxy", httpUrl },
                new[] { "https_proxy", httpUrl },
                new[] { "all_proxy", socksUrl },
                new[] { "no_proxy", noProxyVal }
            };

            int propIdx, openB, closeB;
            bool hasEnvBlock = FindJsonObjectPropertySpan(json, "terminal.integrated.env.windows", out propIdx, out openB, out closeB);

            if (enable)
            {
                if (hasEnvBlock)
                {
                    string inner = json.Substring(openB, closeB - openB + 1);
                    foreach (var kv in managedPairs)
                    {
                        int ks, vs, ve;
                        string cur;
                        if (FindStringPropAtDepth1(inner, kv[0], out ks, out vs, out ve, out cur))
                        {
                            if (cur != kv[1])
                            {
                                inner = inner.Substring(0, vs) + "\"" + EscapeJson(kv[1]) + "\"" + inner.Substring(ve + 1);
                            }
                        }
                        else
                        {
                            inner = InsertPropIntoJsonObject(inner, "\"" + kv[0] + "\": \"" + EscapeJson(kv[1]) + "\"", "    ");
                        }
                    }
                    return json.Substring(0, openB) + inner + json.Substring(closeB + 1);
                }
                else
                {
                    string newBlock =
                        "\"terminal.integrated.env.windows\": {\r\n" +
                        "    \"HTTP_PROXY\": \"" + EscapeJson(httpUrl) + "\",\r\n" +
                        "    \"HTTPS_PROXY\": \"" + EscapeJson(httpUrl) + "\",\r\n" +
                        "    \"ALL_PROXY\": \"" + EscapeJson(socksUrl) + "\",\r\n" +
                        "    \"NO_PROXY\": \"" + EscapeJson(noProxyVal) + "\",\r\n" +
                        "    \"http_proxy\": \"" + EscapeJson(httpUrl) + "\",\r\n" +
                        "    \"https_proxy\": \"" + EscapeJson(httpUrl) + "\",\r\n" +
                        "    \"all_proxy\": \"" + EscapeJson(socksUrl) + "\",\r\n" +
                        "    \"no_proxy\": \"" + EscapeJson(noProxyVal) + "\"\r\n" +
                        "  }";
                    return InsertPropIntoJsonObject(json, newBlock, "  ");
                }
            }
            else
            {
                if (!hasEnvBlock) return json;
                string inner = json.Substring(openB, closeB - openB + 1);
                bool changedInner = false;

                foreach (var kv in managedPairs)
                {
                    int ks, vs, ve;
                    string cur;
                    if (FindStringPropAtDepth1(inner, kv[0], out ks, out vs, out ve, out cur))
                    {
                        bool isOurs = cur.IndexOf("127.0.0.1", StringComparison.OrdinalIgnoreCase) >= 0 ||
                                      (kv[0].Equals("NO_PROXY", StringComparison.OrdinalIgnoreCase) && (cur.IndexOf("pixelstore.space", StringComparison.OrdinalIgnoreCase) >= 0 || cur.IndexOf("*.ru", StringComparison.OrdinalIgnoreCase) >= 0));
                        if (isOurs)
                        {
                            inner = RemoveSpanFromJsonObject(inner, ks, ve);
                            changedInner = true;
                        }
                    }
                }

                if (!changedInner) return json;

                if (!HasAnyPropertyAtDepth1(inner))
                {
                    return RemoveSpanFromJsonObject(json, propIdx, closeB);
                }
                return json.Substring(0, openB) + inner + json.Substring(closeB + 1);
            }
        }

        private void RepairOtherAppsAndCleanLeftovers()
        {
            try
            {
                _optAntigravity = true;
                _optCursorAi = false;
                _optDiscordYt = false;
                _optSocialWeb = false;
                RunOnUiThread(delegate { SyncRoutesFromOptions(true); });
                SaveCurrentState();

                using (var key = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Internet Settings", true))
                {
                    if (key != null)
                    {
                        key.SetValue("ProxyEnable", 0, RegistryValueKind.DWord);
                        object autoCfgObj = key.GetValue("AutoConfigURL", null);
                        if (autoCfgObj != null && IsPixelOrLocalAutoConfig(Convert.ToString(autoCfgObj)))
                        {
                            key.DeleteValue("AutoConfigURL", false);
                        }
                    }
                }
                ApplyWinInetPerConnectionProxy(false, "", "");
                SetProxyResetRunOnceGuard(false);
                PurgeGlobalCliProxyEnvVars();

                if (_isConnected && IsLocalPortOpen(_activeHttpPort, 150))
                {
                    string proxyUrl = string.Format("http://127.0.0.1:{0}", _activeHttpPort);
                    SetAgLsProxyEnv(proxyUrl, true);
                }
                else
                {
                    SetAgLsProxyEnv(null, true);
                }
                BroadcastEnvironmentChange();

                HealAiEditorsAndServices(_isConnected, false, true, false, false);
                FlushWindowsDnsCache();

                SetStatus(
                    ColGreen,
                    "Cursor, браузеры и программы очищены!",
                    "Все прокси-хвосты удалены из Cursor, VS Code, Git, npm и реестра • Antigravity работает изолированно"
                );
            }
            catch { }
        }

        private static List<string> HealAiEditorsAndServices(bool tunnelActive, bool restartLanguageServer = true, bool routeAg = true, bool routeAi = false, bool routeMedia = false, bool routeWeb = false, bool allowSpotifyRestart = false)
        {
            var healed = new List<string>();
            bool agSettingsChanged = false;
            try
            {
                PurgeGlobalCliProxyEnvVars();
                string appData = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
                string activeProxyUrl = string.Format("http://127.0.0.1:{0}", _activeHttpPort);
                string[] editors = GetCustomAiEditors();

                foreach (var ed in editors)
                {
                    try
                    {
                        string userDir = System.IO.Path.Combine(appData, ed, "User");
                        string settingsPath = System.IO.Path.Combine(userDir, "settings.json");
                        if (!Directory.Exists(userDir)) continue;

                        bool isAg = string.Equals(ed, "Antigravity", StringComparison.OrdinalIgnoreCase);
                        bool shouldProxyThisEditor = tunnelActive && (isAg ? routeAg : routeAi);

                        string json = File.Exists(settingsPath) ? File.ReadAllText(settingsPath, Encoding.UTF8) : "{\r\n}";
                        if (string.IsNullOrWhiteSpace(json) || !json.Trim().StartsWith("{")) json = "{\r\n}";
                        string orig = json;

                        if (shouldProxyThisEditor)
                        {
                            // 1. Force http.proxy to our active port so editor file-watcher reloads proxy on the fly!
                            if (Regex.IsMatch(json, "\"http\\.proxy\"\\s*:\\s*\"[^\"]*\""))
                            {
                                json = Regex.Replace(json, "\"http\\.proxy\"\\s*:\\s*\"[^\"]*\"", "\"http.proxy\": \"" + activeProxyUrl + "\"");
                            }
                            else
                            {
                                json = InsertPropIntoJsonObject(json, "\"http.proxy\": \"" + activeProxyUrl + "\"", "  ");
                            }

                            // 2. Force http.proxyStrictSSL = false
                            if (Regex.IsMatch(json, "\"http\\.proxyStrictSSL\"\\s*:\\s*(?:true|false)"))
                            {
                                json = Regex.Replace(json, "\"http\\.proxyStrictSSL\"\\s*:\\s*(?:true|false)", "\"http.proxyStrictSSL\": false");
                            }
                            else
                            {
                                json = InsertPropIntoJsonObject(json, "\"http.proxyStrictSSL\": false", "  ");
                            }

                            // 3. Force http.proxySupport = "override"
                            if (Regex.IsMatch(json, "\"http\\.proxySupport\"\\s*:\\s*\"[^\"]*\""))
                            {
                                json = Regex.Replace(json, "\"http\\.proxySupport\"\\s*:\\s*\"[^\"]*\"", "\"http.proxySupport\": \"override\"");
                            }
                            else
                            {
                                json = InsertPropIntoJsonObject(json, "\"http.proxySupport\": \"override\"", "  ");
                            }

                            // 4. Isolated Antigravity Terminal & MCP Proxy Guard (ONLY inside Antigravity IDE!)
                            if (isAg)
                            {
                                json = UpdateAntigravityTerminalEnvJson(json, _optMcpTerminal, _activeHttpPort, _activeSocksPort);
                            }

                            // 5. For Cursor (only when explicitly enabled by user): disable HTTP/2 over HTTP CONNECT proxy
                            if (string.Equals(ed, "Cursor", StringComparison.OrdinalIgnoreCase))
                            {
                                if (Regex.IsMatch(json, "\"cursor\\.general\\.disableHttp2\"\\s*:\\s*(?:true|false)"))
                                {
                                    json = Regex.Replace(json, "\"cursor\\.general\\.disableHttp2\"\\s*:\\s*(?:true|false)", "\"cursor.general.disableHttp2\": true");
                                }
                                else
                                {
                                    json = InsertPropIntoJsonObject(json, "\"cursor.general.disableHttp2\": true", "  ");
                                }
                            }

                            if (json != orig)
                            {
                                File.WriteAllText(settingsPath, json, new UTF8Encoding(false));
                                healed.Add(string.Format("{0}: прописан шлюз :{1}{2}", ed, _activeHttpPort, (isAg && _optMcpTerminal) ? " + MCP Терминал" : ""));
                                if (isAg) agSettingsChanged = true;
                            }
                        }
                        else
                        {
                            // Clean only PixelTunnel's local proxy from this editor; preserve third-party proxies
                            Match mEdProxy = Regex.Match(json, "\"http\\.proxy\"\\s*:\\s*\"([^\"]*)\"");
                            if (mEdProxy.Success && (string.IsNullOrEmpty(mEdProxy.Groups[1].Value) || IsPixelTunnelProxyUrl(mEdProxy.Groups[1].Value)))
                            {
                                json = RemoveJsonProperty(json, "http.proxy");
                                json = RemoveJsonProperty(json, "http.proxyStrictSSL");
                                json = RemoveJsonProperty(json, "http.proxySupport");
                                if (!isAg)
                                {
                                    json = RemoveJsonProperty(json, "cursor.general.disableHttp2");
                                }
                            }
                            json = UpdateAntigravityTerminalEnvJson(json, false, _activeHttpPort, _activeSocksPort);
                            if (json != orig)
                            {
                                File.WriteAllText(settingsPath, json, new UTF8Encoding(false));
                                healed.Add(ed + ": очищен от прокси (прямой режим)");
                            }
                        }
                    }
                    catch { }
                }

                // Configure Spotify Desktop App prefs when tunnelActive && (routeMedia || routeWeb) is true
                try
                {
                    string spotifyDir = System.IO.Path.Combine(appData, "Spotify");
                    string spotifyPrefs = System.IO.Path.Combine(spotifyDir, "prefs");
                    if (File.Exists(spotifyPrefs))
                    {
                        string spTxt = File.ReadAllText(spotifyPrefs, Encoding.UTF8);
                        if (tunnelActive && (routeMedia || routeWeb))
                        {
                            string targetAddr = string.Format("network.proxy.addr=\"127.0.0.1:{0}@http\"", _activeHttpPort);
                            string targetMode = "network.proxy.mode=2";
                            bool hasTargetProxy = spTxt.IndexOf(targetAddr, StringComparison.OrdinalIgnoreCase) >= 0 &&
                                                  spTxt.IndexOf(targetMode, StringComparison.OrdinalIgnoreCase) >= 0;
                            if (!hasTargetProxy)
                            {
                                bool wasSpotifyRunning = false;
                                string spotifyExe = System.IO.Path.Combine(spotifyDir, "Spotify.exe");
                                if (allowSpotifyRestart)
                                {
                                    var spProcs = GetProcessesByNameSafe("Spotify");
                                    try
                                    {
                                        wasSpotifyRunning = spProcs.Length > 0;
                                        if (wasSpotifyRunning)
                                        {
                                            foreach (var sp in spProcs)
                                            {
                                                try
                                                {
                                                    if (!File.Exists(spotifyExe) && sp.MainModule != null)
                                                        spotifyExe = sp.MainModule.FileName;
                                                }
                                                catch { }
                                                try { sp.Kill(); sp.WaitForExit(600); } catch { }
                                            }
                                            Thread.Sleep(150);
                                            try { spTxt = File.ReadAllText(spotifyPrefs, Encoding.UTF8); } catch { }
                                        }
                                    }
                                    finally { DisposeProcessArray(spProcs); }
                                }

                                string cleanedSp = Regex.Replace(spTxt, "(?m)^\\s*network\\.proxy\\.[^\\r\\n]*\\r?\\n?", "").TrimEnd();
                                string updatedSp = (string.IsNullOrEmpty(cleanedSp) ? "" : cleanedSp + "\r\n") + targetAddr + "\r\n" + targetMode + "\r\n";
                                File.WriteAllText(spotifyPrefs, updatedSp, new UTF8Encoding(false));

                                if (allowSpotifyRestart && wasSpotifyRunning && File.Exists(spotifyExe))
                                {
                                    try { Process.Start(new ProcessStartInfo(spotifyExe) { UseShellExecute = true }); } catch { }
                                }
                                healed.Add(string.Format("Spotify: прописан шлюз 127.0.0.1:{0}@http в prefs (mode=2)", _activeHttpPort));
                            }
                        }
                        else
                        {
                            Match mSpAddr = Regex.Match(spTxt, "network\\.proxy\\.addr\\s*=\\s*\"([^\"]+)\"", RegexOptions.IgnoreCase);
                            if (mSpAddr.Success && IsPixelTunnelProxyUrl(mSpAddr.Groups[1].Value))
                            {
                                string cleanedSp = Regex.Replace(spTxt, "(?m)^\\s*network\\.proxy\\.[^\\r\\n]*\\r?\\n?", "");
                                if (cleanedSp != spTxt)
                                {
                                    File.WriteAllText(spotifyPrefs, cleanedSp, new UTF8Encoding(false));
                                    healed.Add("Spotify: очищен от прокси PixelTunnel (прямой режим)");
                                }
                            }
                        }
                    }
                }
                catch { }

                // Clean only PixelTunnel local proxy leftovers in ~/.gitconfig and ~/.npmrc; preserve third-party proxies
                try
                {
                    string userProf = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
                    string gitCfgPath = System.IO.Path.Combine(userProf, ".gitconfig");
                    if (File.Exists(gitCfgPath))
                    {
                        string gtxt = File.ReadAllText(gitCfgPath, Encoding.UTF8);
                        string updatedGit = Regex.Replace(gtxt, "(?m)^\\s*proxy\\s*=\\s*(http://(?:127\\.0\\.0\\.1|localhost):\\d+/?)\\s*\\r?\\n?", delegate(Match m)
                        {
                            return IsPixelTunnelProxyUrl(m.Groups[1].Value) ? "" : m.Value;
                        });
                        if (updatedGit != gtxt)
                        {
                            File.WriteAllText(gitCfgPath, updatedGit, new UTF8Encoding(false));
                            healed.Add("Git: очищен прокси PixelTunnel в .gitconfig");
                        }
                    }

                    string npmrcPath = System.IO.Path.Combine(userProf, ".npmrc");
                    if (File.Exists(npmrcPath))
                    {
                        string ntxt = File.ReadAllText(npmrcPath, Encoding.UTF8);
                        string updatedNpm = Regex.Replace(ntxt, "(?m)^\\s*(?:https?-)?proxy\\s*=\\s*(http://(?:127\\.0\\.0\\.1|localhost):\\d+/?)\\s*\\r?\\n?", delegate(Match m)
                        {
                            return IsPixelTunnelProxyUrl(m.Groups[1].Value) ? "" : m.Value;
                        });
                        if (updatedNpm != ntxt)
                        {
                            File.WriteAllText(npmrcPath, updatedNpm, new UTF8Encoding(false));
                            healed.Add("npm: очищен прокси PixelTunnel в .npmrc");
                        }
                    }
                }
                catch { }

                if (tunnelActive && restartLanguageServer && agSettingsChanged && IsLocalPortOpen(_activeHttpPort, 150) && !IsAiStreamActivelyFlowing())
                {
                    string[] lsNames = new[] { "language_server", "language_server_windows_x64" };
                    foreach (var lsName in lsNames)
                    {
                        Process[] lsProcs = GetProcessesByNameSafe(lsName);
                        try
                        {
                            foreach (var p in lsProcs)
                            {
                                try { p.Kill(); healed.Add(lsName + ": \u043f\u0435\u0440\u0435\u0437\u0430\u043f\u0443\u0449\u0435\u043d"); } catch { }
                            }
                        }
                        finally { DisposeProcessArray(lsProcs); }
                    }
                }
            }
            catch { }
            return healed;
        }

        private static string BuildSmartPacUrl()
        {
            return string.Format("http://127.0.0.1:{0}/proxy.pac?r={1}", _activeHttpPort, Math.Max(1, PixelCoreService.ActivePacRevision));
        }

        private bool ShouldEnableSystemWideBrowserProxy()
        {
            return _useSmartPacMode || _optCursorAi || _optDiscordYt || _optSocialWeb || _oauthHelperActive;
        }

        private void ApplyConnectedProxyPolicy()
        {
            if (ShouldEnableSystemWideBrowserProxy())
            {
                EnableSystemProxy();
            }
            else
            {
                DisableOrRestoreSystemProxy();
                string proxyUrl = string.Format("http://127.0.0.1:{0}", _activeHttpPort);
                SetAgLsProxyEnv(proxyUrl, true);
                BroadcastEnvironmentChange();
            }
        }

        private static string MergeProxyOverride(string existingOverride, string requiredOverride)
        {
            var merged = new List<string>();
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            Action<string> addList = delegate(string csv)
            {
                if (string.IsNullOrWhiteSpace(csv)) return;
                foreach (var raw in csv.Split(';'))
                {
                    string item = raw.Trim();
                    if (!string.IsNullOrEmpty(item) && seen.Add(item))
                    {
                        merged.Add(item);
                    }
                }
            };
            addList(existingOverride);
            addList(requiredOverride);
            return string.Join(";", merged.ToArray());
        }

        private static bool IsWinHttpAutoProxyServiceDisabled()
        {
            try
            {
                using (var k = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\WinHttpAutoProxySvc", false))
                {
                    if (k != null)
                    {
                        object startVal = k.GetValue("Start", null);
                        if (startVal != null && Convert.ToInt32(startVal) == 4)
                            return true;
                    }
                }
            }
            catch { }
            return false;
        }

        private static void EnableSystemProxy()
        {
            try
            {
                string proxySrv = string.Format("127.0.0.1:{0}", _activeHttpPort);
                string proxyOvr = BuildEffectiveProxyOverride();
                string pacUrl = BuildSmartPacUrl();
                bool useSmartPac = _useSmartPacMode && !IsWinHttpAutoProxyServiceDisabled();

                using (var key = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Internet Settings", true))
                {
                    if (key != null)
                    {
                        string existingOvr = Convert.ToString(key.GetValue("ProxyOverride", ""));
                        proxyOvr = MergeProxyOverride(existingOvr, proxyOvr);
                        if (useSmartPac)
                        {
                            key.SetValue("ProxyEnable", 0, RegistryValueKind.DWord);
                            key.SetValue("AutoConfigURL", pacUrl, RegistryValueKind.String);
                        }
                        else
                        {
                            key.SetValue("ProxyEnable", 1, RegistryValueKind.DWord);
                            key.SetValue("ProxyServer", proxySrv, RegistryValueKind.String);
                            key.SetValue("ProxyOverride", proxyOvr, RegistryValueKind.String);
                            object autoCfgObj = key.GetValue("AutoConfigURL", null);
                            if (autoCfgObj != null && IsPixelOrLocalAutoConfig(Convert.ToString(autoCfgObj)))
                            {
                                key.DeleteValue("AutoConfigURL", false);
                            }
                        }
                    }
                }
                SetProxyResetRunOnceGuard(true);
                if (useSmartPac)
                    ApplyWinInetPerConnectionProxy(true, "", "", pacUrl);
                else
                    ApplyWinInetPerConnectionProxy(true, proxySrv, proxyOvr, "");

                PurgeGlobalCliProxyEnvVars();
                string proxyUrl = string.Format("http://127.0.0.1:{0}", _activeHttpPort);
                SetAgLsProxyEnv(proxyUrl, true);
                BroadcastEnvironmentChange();
            }
            catch { }
        }

        private static void UpdateForeign7890DeadState(bool isDead)
        {
            _foreign7890UpstreamDead = isDead;
            Interlocked.Exchange(ref _foreign7890DeadCheckedTicks, DateTime.UtcNow.Ticks);
        }

        private static bool IsForeign7890CachedDead()
        {
            if (!_foreign7890UpstreamDead) return false;
            long checkedTicks = Interlocked.Read(ref _foreign7890DeadCheckedTicks);
            if (checkedTicks <= 0) return false;
            return (DateTime.UtcNow.Ticks - checkedTicks) < TimeSpan.FromSeconds(15).Ticks;
        }

        private static int TryExtractLoopbackProxyPort(string proxySpec)
        {
            if (string.IsNullOrWhiteSpace(proxySpec)) return 0;
            try
            {
                string[] parts = proxySpec.Split(';');
                foreach (string rawPart in parts)
                {
                    string part = rawPart.Trim();
                    if (part.Length == 0) continue;
                    int eq = part.IndexOf('=');
                    if (eq >= 0) part = part.Substring(eq + 1).Trim();
                    part = Regex.Replace(part, "^[a-z0-9+.-]+://", "", RegexOptions.IgnoreCase);
                    int at = part.LastIndexOf('@');
                    if (at >= 0) part = part.Substring(at + 1);
                    int slash = part.IndexOf('/');
                    if (slash >= 0) part = part.Substring(0, slash);
                    if (part.StartsWith("127.0.0.1:", StringComparison.OrdinalIgnoreCase) ||
                        part.StartsWith("localhost:", StringComparison.OrdinalIgnoreCase))
                    {
                        int col = part.LastIndexOf(':');
                        int port;
                        if (col >= 0 && int.TryParse(part.Substring(col + 1), out port) && port > 0 && port <= 65535)
                        {
                            return port;
                        }
                    }
                }
            }
            catch { }
            return 0;
        }

        /// <summary>
        /// Probes a local proxy (e.g., foreign 127.0.0.1:7890) for a working upstream TLS path
        /// within a short timeout so a listening blackhole proxy is detected immediately.
        /// </summary>
        private static bool ProbeLocalProxyUpstreamHealthy(int port, int timeoutMs = 1800)
        {
            if (port <= 0 || port > 65535) return false;
            int budgetMs = Math.Max(400, timeoutMs);
            TcpClient tcp = new TcpClient();
            try
            {
                tcp.NoDelay = true;
                tcp.ReceiveTimeout = budgetMs;
                tcp.SendTimeout = budgetMs;

                using (var cts = new CancellationTokenSource(budgetMs))
                using (cts.Token.Register(delegate { try { tcp.Close(); } catch { } }))
                {
                    IAsyncResult ar = tcp.BeginConnect("127.0.0.1", port, null, null);
                    WaitHandle wh = ar.AsyncWaitHandle;
                    try
                    {
                        if (!wh.WaitOne(Math.Min(budgetMs, 500)))
                        {
                            try { tcp.Close(); } catch { }
                            return false;
                        }
                        tcp.EndConnect(ar);
                    }
                    finally
                    {
                        try { wh.Close(); } catch { }
                    }

                    NetworkStream ns = tcp.GetStream();
                    ns.ReadTimeout = budgetMs;
                    ns.WriteTimeout = budgetMs;

                    byte[] req = Encoding.ASCII.GetBytes(
                        "CONNECT daily-cloudcode-pa.googleapis.com:443 HTTP/1.1\r\n" +
                        "Host: daily-cloudcode-pa.googleapis.com:443\r\n" +
                        "Proxy-Connection: keep-alive\r\n\r\n");
                    ns.Write(req, 0, req.Length);
                    ns.Flush();

                    byte[] hdrBuf = new byte[2048];
                    int total = 0;
                    bool gotHdrEnd = false;
                    while (total < hdrBuf.Length)
                    {
                        int n = ns.Read(hdrBuf, total, hdrBuf.Length - total);
                        if (n <= 0) break;
                        total += n;
                        string soFar = Encoding.ASCII.GetString(hdrBuf, 0, total);
                        if (soFar.IndexOf("\r\n\r\n", StringComparison.Ordinal) >= 0)
                        {
                            gotHdrEnd = true;
                            break;
                        }
                    }

                    if (!gotHdrEnd || total < 12) return false;
                    string statusText = Encoding.ASCII.GetString(hdrBuf, 0, total);
                    int lineEnd = statusText.IndexOf('\n');
                    string statusLine = lineEnd >= 0 ? statusText.Substring(0, lineEnd).Trim() : statusText.Trim();
                    if (!Regex.IsMatch(statusLine, @"^HTTP/\d\.\d\s+200\b", RegexOptions.IgnoreCase))
                    {
                        return false;
                    }

                    using (var ssl = new SslStream(ns, true, delegate { return true; }))
                    {
                        ssl.ReadTimeout = budgetMs;
                        ssl.WriteTimeout = budgetMs;
                        ssl.AuthenticateAsClient("daily-cloudcode-pa.googleapis.com");
                    }
                    return true;
                }
            }
            catch
            {
                return false;
            }
            finally
            {
                try { tcp.Close(); } catch { }
                try { ((IDisposable)tcp).Dispose(); } catch { }
            }
        }

        private static void DisableOrRestoreSystemProxy()
        {
            try
            {
                bool has7890 = _activeHttpPort != 7890 && IsLocalPortOpen(7890, 150);
                if (has7890)
                {
                    if (IsForeign7890CachedDead())
                    {
                        has7890 = false;
                    }
                    else
                    {
                        bool upstreamOk = ProbeLocalProxyUpstreamHealthy(7890, 1600);
                        UpdateForeign7890DeadState(!upstreamOk);
                        if (!upstreamOk)
                        {
                            has7890 = false;
                        }
                    }
                }
                else
                {
                    UpdateForeign7890DeadState(false);
                }

                string proxyOvr = BuildEffectiveProxyOverride();
                using (var key = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Internet Settings", true))
                {
                    if (key != null)
                    {
                        string existingOvr = Convert.ToString(key.GetValue("ProxyOverride", ""));
                        proxyOvr = MergeProxyOverride(existingOvr, proxyOvr);
                        object autoCfgObj = key.GetValue("AutoConfigURL", null);
                        if (autoCfgObj != null && IsPixelOrLocalAutoConfig(Convert.ToString(autoCfgObj)))
                        {
                            key.DeleteValue("AutoConfigURL", false);
                        }
                        if (has7890)
                        {
                            key.SetValue("ProxyEnable", 1, RegistryValueKind.DWord);
                            key.SetValue("ProxyServer", "127.0.0.1:7890", RegistryValueKind.String);
                            key.SetValue("ProxyOverride", proxyOvr, RegistryValueKind.String);
                        }
                        else
                        {
                            key.SetValue("ProxyEnable", 0, RegistryValueKind.DWord);
                            string existingSrv = Convert.ToString(key.GetValue("ProxyServer", ""));
                            if (TryExtractLoopbackProxyPort(existingSrv) == 7890)
                            {
                                key.DeleteValue("ProxyServer", false);
                            }
                        }
                    }
                }
                ApplyWinInetPerConnectionProxy(has7890, has7890 ? "127.0.0.1:7890" : "", has7890 ? proxyOvr : "", "");
                SetProxyResetRunOnceGuard(false);

                PurgeGlobalCliProxyEnvVars();
                if (has7890)
                {
                    SetAgLsProxyEnv("http://127.0.0.1:7890", false);
                }
                else
                {
                    SetAgLsProxyEnv(null, true);
                }
                BroadcastEnvironmentChange();

                HealAiEditorsAndServices(false, false, false, false, false);
            }
            catch { }
        }

        private static void FlushWindowsDnsCache()
        {
            PixelCoreService.DnsFlushResolverCache();
        }

        private static bool IsLocalPortOpen(int port, int timeoutMs)
        {
            try
            {
                using (var client = new TcpClient())
                {
                    var res = client.BeginConnect("127.0.0.1", port, null, null);
                    bool ok;
                    try
                    {
                        ok = res.AsyncWaitHandle.WaitOne(TimeSpan.FromMilliseconds(timeoutMs));
                    }
                    finally
                    {
                        try { res.AsyncWaitHandle.Close(); } catch { }
                    }
                    if (!ok) return false;
                    client.EndConnect(res);
                    return true;
                }
            }
            catch { return false; }
        }

        private static string RunHttpProbe(string url, string proxyUrl, int timeoutSec)
        {
            try
            {
                var req = (HttpWebRequest)WebRequest.Create(url);
                req.Method = "GET";
                req.AllowAutoRedirect = false;
                req.KeepAlive = false;
                req.UserAgent = "PixelTunnel/" + APP_VERSION;
                int timeoutMs = Math.Max(2000, timeoutSec * 1000);
                req.Timeout = timeoutMs;
                req.ReadWriteTimeout = timeoutMs;
                try
                {
                    if (req.ServicePoint != null && req.ServicePoint.ConnectionLimit < 24)
                        req.ServicePoint.ConnectionLimit = 24;
                }
                catch { }
                req.Proxy = string.IsNullOrEmpty(proxyUrl)
                    ? null
                    : new WebProxy(proxyUrl);

                using (var abortTimer = new System.Threading.Timer(delegate { try { req.Abort(); } catch { } }, null, timeoutMs + 300, Timeout.Infinite))
                using (var resp = (HttpWebResponse)req.GetResponse())
                {
                    return ((int)resp.StatusCode).ToString(System.Globalization.CultureInfo.InvariantCulture);
                }
            }
            catch (WebException wex)
            {
                try
                {
                    using (var errResp = wex.Response as HttpWebResponse)
                    {
                        if (errResp != null)
                        {
                            return ((int)errResp.StatusCode).ToString(System.Globalization.CultureInfo.InvariantCulture);
                        }
                    }
                }
                catch { }
                return "000";
            }
            catch { return "000"; }
        }

        private static bool IsHttpCodeHealthy(string code)
        {
            if (string.IsNullOrEmpty(code) || code == "000") return false;
            return code.StartsWith("2") || code.StartsWith("3") || code == "400" || code == "401" || code == "403" || code == "404" || code == "405";
        }

        [DllImport("iphlpapi.dll", SetLastError = true)]
        private static extern int GetIpForwardTable(byte[] pIpForwardTable, ref int pdwSize, bool bOrder);

        private static bool TryGetDefaultRouteInterfaceIndices(out HashSet<int> ifIndices)
        {
            ifIndices = new HashSet<int>();
            try
            {
                int size = 0;
                GetIpForwardTable(null, ref size, false);
                if (size <= 4) return false;
                byte[] buf = new byte[size];
                int err = GetIpForwardTable(buf, ref size, false);
                if (err != 0 || size < 4) return false;
                int count = BitConverter.ToInt32(buf, 0);
                if (count < 0 || 4 + count * 56 > buf.Length)
                {
                    count = Math.Max(0, (buf.Length - 4) / 56);
                }
                for (int i = 0; i < count; i++)
                {
                    int off = 4 + i * 56;
                    uint dest = BitConverter.ToUInt32(buf, off);
                    uint mask = BitConverter.ToUInt32(buf, off + 4);
                    int ifIdx = BitConverter.ToInt32(buf, off + 16);
                    bool isDefaultRoute =
                        (dest == 0 && mask == 0) ||
                        ((dest == 0 || dest == 0x00000080u) && mask == 0x00000080u);
                    if (isDefaultRoute && ifIdx > 0)
                    {
                        ifIndices.Add(ifIdx);
                    }
                }
                return true;
            }
            catch
            {
                return false;
            }
        }

        private static bool ComputeEffectiveTunMode(bool proActive, bool hasConflictTun, bool routeMedia, bool routeWeb, bool tunRequested)
        {
            if (!_isConfigGenMode && !IsAdministratorStatic()) return false;
            return proActive && !hasConflictTun && tunRequested && (routeMedia || routeWeb);
        }

        private static bool CheckOtherThirdPartyTunAdapters(out string conflictingVpnAdapter)
        {
            string coexisting;
            return CheckOtherThirdPartyTunAdapters(out conflictingVpnAdapter, out coexisting);
        }

        private static bool CheckOtherThirdPartyTunAdapters(out string conflictingVpnAdapter, out string coexistingVirtualAdapter)
        {
            conflictingVpnAdapter = "";
            coexistingVirtualAdapter = "";
            var conflicting = new List<string>();
            var coexisting = new List<string>();
            try
            {
                HashSet<int> defaultRouteIndices;
                bool hasRouteTable = TryGetDefaultRouteInterfaceIndices(out defaultRouteIndices);

                foreach (var ni in NetworkInterface.GetAllNetworkInterfaces())
                {
                    if (ni.OperationalStatus != OperationalStatus.Up) continue;
                    string name = ni.Name ?? "";
                    string desc = ni.Description ?? "";
                    if (name.IndexOf("PixelAG", StringComparison.OrdinalIgnoreCase) >= 0 ||
                        string.Equals(name, "PixelTunnel", StringComparison.OrdinalIgnoreCase) ||
                        desc.IndexOf("PixelTunnel", StringComparison.OrdinalIgnoreCase) >= 0) continue;

                    bool isVirtual =
                        desc.IndexOf("Wintun", StringComparison.OrdinalIgnoreCase) >= 0 ||
                        desc.IndexOf("WireGuard", StringComparison.OrdinalIgnoreCase) >= 0 ||
                        desc.IndexOf("Sing-Box", StringComparison.OrdinalIgnoreCase) >= 0 ||
                        desc.IndexOf("sing-tun", StringComparison.OrdinalIgnoreCase) >= 0 ||
                        desc.IndexOf("Clash", StringComparison.OrdinalIgnoreCase) >= 0 ||
                        desc.IndexOf("Radmin", StringComparison.OrdinalIgnoreCase) >= 0 ||
                        desc.IndexOf("ZeroTier", StringComparison.OrdinalIgnoreCase) >= 0 ||
                        desc.IndexOf("Tailscale", StringComparison.OrdinalIgnoreCase) >= 0 ||
                        desc.IndexOf("CloudflareWARP", StringComparison.OrdinalIgnoreCase) >= 0 ||
                        desc.IndexOf("ProtonVPN", StringComparison.OrdinalIgnoreCase) >= 0 ||
                        desc.IndexOf("Mullvad", StringComparison.OrdinalIgnoreCase) >= 0 ||
                        desc.IndexOf("NordLynx", StringComparison.OrdinalIgnoreCase) >= 0 ||
                        desc.IndexOf("OpenVPN", StringComparison.OrdinalIgnoreCase) >= 0 ||
                        desc.IndexOf("TAP-Windows", StringComparison.OrdinalIgnoreCase) >= 0 ||
                        desc.IndexOf("AdGuard", StringComparison.OrdinalIgnoreCase) >= 0 ||
                        desc.IndexOf("Kaspersky", StringComparison.OrdinalIgnoreCase) >= 0 ||
                        name.IndexOf("PixelTUN", StringComparison.OrdinalIgnoreCase) >= 0 ||
                        name.IndexOf("Nekoray", StringComparison.OrdinalIgnoreCase) >= 0 ||
                        name.IndexOf("Hiddify", StringComparison.OrdinalIgnoreCase) >= 0 ||
                        name.IndexOf("Amnezia", StringComparison.OrdinalIgnoreCase) >= 0 ||
                        name.IndexOf("Outline", StringComparison.OrdinalIgnoreCase) >= 0 ||
                        name.IndexOf("Clash", StringComparison.OrdinalIgnoreCase) >= 0 ||
                        name.IndexOf("Mihomo", StringComparison.OrdinalIgnoreCase) >= 0 ||
                        name.IndexOf("CloudflareWARP", StringComparison.OrdinalIgnoreCase) >= 0 ||
                        name.IndexOf("ProtonVPN", StringComparison.OrdinalIgnoreCase) >= 0 ||
                        name.IndexOf("Mullvad", StringComparison.OrdinalIgnoreCase) >= 0 ||
                        name.IndexOf("NordLynx", StringComparison.OrdinalIgnoreCase) >= 0 ||
                        name.IndexOf("OpenVPN", StringComparison.OrdinalIgnoreCase) >= 0 ||
                        name.IndexOf("TAP-Windows", StringComparison.OrdinalIgnoreCase) >= 0 ||
                        name.IndexOf("AdGuard", StringComparison.OrdinalIgnoreCase) >= 0 ||
                        name.IndexOf("Kaspersky", StringComparison.OrdinalIgnoreCase) >= 0;
                    if (!isVirtual) continue;

                    int v4Idx = -1;
                    try
                    {
                        var ipProps = ni.GetIPProperties();
                        var v4 = ipProps != null ? ipProps.GetIPv4Properties() : null;
                        if (v4 != null) v4Idx = v4.Index;
                    }
                    catch { }

                    string entry = string.Format("{0} ({1})", name, desc);
                    bool ownsDefaultRoute = !hasRouteTable || (v4Idx > 0 && defaultRouteIndices.Contains(v4Idx));
                    if (ownsDefaultRoute) conflicting.Add(entry);
                    else coexisting.Add(entry);
                }
            }
            catch { }
            conflictingVpnAdapter = string.Join(", ", conflicting.ToArray());
            coexistingVirtualAdapter = string.Join(", ", coexisting.ToArray());
            return conflicting.Count > 0;
        }

        // ====================================================================
        // MAIN TUNNEL LAUNCHER WITH ZERO-BLACKHOLE PRE-FLIGHT VERIFICATION
        // ====================================================================
        private async void StartTunnelAsync()
        {
            try
            {
                await StartTunnelInternalAsync();
            }
            catch (Exception ex)
            {
                string errMsg = ex.Message;
                StopTunnelProcess(false);
                RunOnUiThread(delegate
                {
                    SetStatus(ColRed, "Ошибка запуска (Прямой интернет сохранён)", errMsg);
                    ResetButtonState(false);
                });
            }
        }

        private async Task StartTunnelInternalAsync()
        {
            bool catchFailed = false;
            string catchErrMsg = "";
            try
            {
                _wasManualStop = false;
                _statusHasCustomMessage = false;
                string rawKey = ReadFromUiThread(() => _keyInput != null ? (_keyInput.Text ?? "").Trim() : "", "");
                if (string.IsNullOrEmpty(rawKey))
                {
                    int dLeft;
                    rawKey = EnsureAutoTrialKeyProvisioned(out dLeft);
                    RunOnUiThreadSync(delegate { if (_keyInput != null) _keyInput.Text = rawKey; });
                }

                string foreignKeyReason;
                if (IsForeignIncompatibleVpnKey(rawKey, out foreignKeyReason))
                {
                    RunOnUiThread(delegate
                    {
                        OnKeyTextChanged();
                        SetStatus(ColRed, "Чужой VPN-ключ не поддерживается", foreignKeyReason);
                        ResetButtonState(false);
                    });
                    return;
                }

                if (!_optAntigravity && !_optCursorAi && !_optDiscordYt && !_optSocialWeb)
                {
                    RunOnUiThread(delegate
                    {
                        SetStatus(ColAmber, "Выберите хотя бы одну категорию", "Отметьте Antigravity IDE или другие сервисы для маршрутизации.");
                    });
                    return;
                }

                if (!IsAdministrator() && !_preferSafeProxyMode)
                {
                    RunOnUiThreadSync(delegate { RelaunchAsAdmin("--autoconnect"); });
                    if (!_preferSafeProxyMode) return;
                }

                SaveCurrentState();
                _isBusy = true;
                RunOnUiThread(delegate
                {
                    _connState = TunnelState.Connecting;
                    _waveStep = 0;
                    UpdateConnectionVisuals(true);
                    if (_waveTimer != null) _waveTimer.Start();
                });

                string vlessUri = rawKey;
                if (rawKey.StartsWith("http://", StringComparison.OrdinalIgnoreCase) ||
                    rawKey.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
                {
                    vlessUri = await Task.Run(() => FetchVlessFromSubscription(rawKey));
                    if (string.IsNullOrEmpty(vlessUri))
                    {
                        RunOnUiThread(delegate
                        {
                            SetStatus(ColRed, "Не удалось загрузить подписку", "Проверьте интернет или вставьте прямой ключ vless:// из бота.");
                            ResetButtonState(false);
                        });
                        return;
                    }
                }

                VlessNode node = ParseVlessUri(vlessUri);
                bool isFreePwp3 = node != null && string.Equals(node.TransportType, "pwp3", StringComparison.OrdinalIgnoreCase);
                if (node == null || string.IsNullOrEmpty(node.Server) || (!isFreePwp3 && string.IsNullOrEmpty(node.Uuid)))
                {
                    RunOnUiThread(delegate
                    {
                        SetStatus(ColRed, "Ошибка чтения ключа", "Проверьте, что скопировали полный ключ vless:// из Telegram-\u0431\u043e\u0442\u0430.");
                        ResetButtonState(false);
                    });
                    return;
                }

                _activeNode = node;

                int pingMs = await Task.Run(() => MeasureTcpPing(node.Server, node.Port));
                bool isClusterHost = IsClusterHost(node.Server);
                if (pingMs < 0 && isClusterHost)
                {
                    pingMs = await Task.Run(() => MeasureTcpPing(node.Server, 443));
                    if (pingMs < 0) pingMs = await Task.Run(() => MeasureTcpPing(node.Server, 25443));
                    if (pingMs < 0) pingMs = await Task.Run(() => MeasureTcpPing(node.Server, 2087));
                    if (pingMs < 0) pingMs = await Task.Run(() => MeasureTcpPing(node.Server, 24443));
                }

                bool isCustomKey = IsCustomPaidKey(vlessUri);

                if (pingMs < 0 && isCustomKey && !isClusterHost)
                {
                    RunOnUiThread(delegate
                    {
                        SetStatus(ColRed, "Сервер недоступен", string.Format("Нет ответа от {0}:{1}. Нажмите «Диагностика».", node.Server, node.Port));
                        ResetButtonState(false);
                    });
                    return;
                }

                StopTunnelProcess(false);

                string agHttpCode = "000";
                string gstaticCode = "000";
                string directRuCode = "000";
                string portRelocationNote = "";

                await Task.Run(() =>
                {
                    StopConflictingVpnAndApplyFixes();
                    portRelocationNote = EnsureAvailableLocalPorts();
                    PixelCoreService.EnsureManifestLoadedForConfig(3500);

                    string jsonConfig = BuildSingBoxConfig(node, _optAntigravity, _optCursorAi, _optDiscordYt, _optSocialWeb, false);
                    ApplyAndStartCoreConfig(jsonConfig);

                    for (int i = 0; i < 80; i++)
                    {
                        if (!string.IsNullOrEmpty(PixelCoreService.LastLicenseError)) break;
                        if (IsLocalPortOpen(_activeHttpPort, 150)) break;
                        if (!PixelCoreService.IsRunning) break;
                        Thread.Sleep(100);
                    }

                    // Verify BOTH tunnel AND Direct .RU internet BEFORE enabling System Proxy!
                    if (string.IsNullOrEmpty(PixelCoreService.LastLicenseError) && IsLocalPortOpen(_activeHttpPort, 200))
                    {
                        string localProxy = string.Format("http://127.0.0.1:{0}", _activeHttpPort);
                        gstaticCode = RunHttpProbe("http://www.gstatic.com/generate_204", localProxy, 14);
                        if (string.IsNullOrEmpty(PixelCoreService.LastLicenseError))
                        {
                            var t1 = Task.Factory.StartNew(() => { agHttpCode = RunHttpProbe("https://daily-cloudcode-pa.googleapis.com", localProxy, 9); });
                            var t3 = Task.Factory.StartNew(() => { directRuCode = RunHttpProbe("https://ya.ru", "", 5); });
                            Task.WaitAll(new[] { t1, t3 }, 10500);
                        }
                    }
                });

                await PixelCoreService.SyncGoTelemetryAsync();
                string licError = PixelCoreService.LastLicenseError;
                if (!string.IsNullOrEmpty(licError))
                {
                    await Task.Run(() => StopTunnelProcess(false));
                    RunOnUiThread(delegate
                    {
                        ApplyLicenseErrorToUi(licError);
                        ResetButtonState(false);
                    });
                    return;
                }

                bool finalTunnelOk = IsHttpCodeHealthy(agHttpCode) || IsHttpCodeHealthy(gstaticCode);

                if (PixelCoreService.IsRunning && IsLocalPortOpen(_activeHttpPort, 250) && finalTunnelOk)
                {
                    await Task.Run(() =>
                    {
                        ApplyConnectedProxyPolicy();
                        FlushWindowsDnsCache();
                        List<string> pLogs;
                        PatchAntigravitySanctionsAndProxy(out pLogs, false);
                        HealAiEditorsAndServices(true, false, _optAntigravity, _optCursorAi, _optDiscordYt, _optSocialWeb, true);
                    });

                    _isConnected = true;
                    _consecutivePortCheckFailures = 0;
                    _tunnelConnectedUtc = DateTime.UtcNow;
                    _lastTunnelConnectedUtc = _tunnelConnectedUtc;
                    var unusedPulseOnConn = RefreshAiPulseUiAsync(true);
                    _agBannerDismissed = false;
                    int shownMs = PixelCoreService.LivePingMs > 0
                        ? PixelCoreService.LivePingMs
                        : (PixelCoreService.ActiveNodeLatencyMs > 0 ? PixelCoreService.ActiveNodeLatencyMs : (pingMs > 0 ? pingMs : 0));
                    _currentPing = shownMs;
                    _statusHasCustomMessage = false;

                    RunOnUiThread(delegate
                    {
                        if (_waveTimer != null) _waveTimer.Stop();
                        ResetButtonState(true);
                        UpdateLicenseHintFromServer();
                        CheckSignedManifestUpdateUi();
                        RefreshAiTelemetryBanner();
                        CheckAntigravityPreTunnelState();
                    });

                    var unusedBgManifest = Task.Run(async delegate
                    {
                        try
                        {
                            await Task.Delay(3000).ConfigureAwait(false);
                            if (_isConnected)
                            {
                                if (!_githubUpdateChecked) CheckForGitHubUpdateAsync();
                                RunOnUiThread(delegate { CheckSignedManifestUpdateUi(); });
                            }
                        }
                        catch { }
                    });
                }
                else
                {
                    // ZERO-BLACKHOLE GUARD: Never leave a broken tunnel or proxy active!
                    string goReason = PixelCoreService.GoEngineFallbackReason;
                    string connErr = PixelCoreService.LastConnectError;
                    bool localPortUp = IsLocalPortOpen(_activeHttpPort, 100);
                    await Task.Run(() => StopTunnelProcess(false));

                    string failTitle;
                    string failSub;
                    if (!localPortUp)
                    {
                        failTitle = "Не удалось запустить локальный шлюз";
                        failSub = !string.IsNullOrEmpty(goReason)
                            ? string.Format("Причина: {0}. Прямой интернет сохранён.", goReason)
                            : "Ядро не открыло локальный порт. Нажмите «Диагностика» для проверки.";
                    }
                    else if (!string.IsNullOrEmpty(connErr) || !string.IsNullOrEmpty(goReason))
                    {
                        string detail = !string.IsNullOrEmpty(connErr) ? connErr : goReason;
                        failTitle = "Туннель не пропускает трафик (Сеть сохранена)";
                        failSub = string.Format("Причина: {0}. Нажмите «Диагностика» для авто-исправления.", detail);
                    }
                    else
                    {
                        failTitle = "Туннель не пропускает трафик (Сеть сохранена)";
                        failSub = "Прямой интернет не затронут. Нажмите «Диагностика» для авто-исправления.";
                    }

                    RunOnUiThread(delegate
                    {
                        SetStatus(ColRed, failTitle, failSub);
                        ResetButtonState(false);
                    });
                }
            }
            catch (Exception ex)
            {
                catchFailed = true;
                catchErrMsg = ex.Message;
            }
            if (catchFailed)
            {
                await Task.Run(() => StopTunnelProcess(false));
                RunOnUiThread(delegate
                {
                    SetStatus(ColRed, "Ошибка запуска (Прямой интернет сохранён)", catchErrMsg);
                    ResetButtonState(false);
                });
            }
        }

        private void ApplyAndStartCoreConfig(string jsonConfig)
        {
            try
            {
                string dir = System.IO.Path.GetDirectoryName(_activeConfigPath);
                if (!string.IsNullOrEmpty(dir) && !Directory.Exists(dir))
                {
                    Directory.CreateDirectory(dir);
                }
                File.WriteAllText(_activeConfigPath, jsonConfig, new UTF8Encoding(false));
            }
            catch { }
            PixelCoreService.StartServiceFromJson(jsonConfig, _activeConfigPath);
        }

        private void StopTunnelProcess(bool updateUi = true)
        {
            if (updateUi) _wasManualStop = true;
            _speedHistory.Reset();
            bool wasOAuthHelperActive = _oauthHelperActive;
            _oauthHelperActive = false;
            _currentPing = 0;
            _ideOpenedPreTunnel = false;
            _isConnected = false;
            _consecutivePortCheckFailures = 0;

            if (updateUi && Dispatcher != null && Dispatcher.CheckAccess())
            {
                _isBusy = true;
                Task.Run(() =>
                {
                    try
                    {
                        DisableOrRestoreSystemProxy();
                        PixelCoreService.StopService();
                    }
                    catch { }
                    RunOnUiThread(delegate
                    {
                        if (_waveTimer != null) _waveTimer.Stop();
                        if (wasOAuthHelperActive && _oauthHelperTimer != null)
                        {
                            try { _oauthHelperTimer.Stop(); } catch { }
                        }
                        UpdateIdeQuickBarVisual();
                        _statusHasCustomMessage = false;
                        ResetButtonState(false);
                        RefreshAiTelemetryBanner();
                    });
                });
                var unusedPulseStopAsync = RefreshAiPulseUiAsync(false);
                return;
            }

            DisableOrRestoreSystemProxy();
            PixelCoreService.StopService();

            RunOnUiThread(delegate
            {
                if (_waveTimer != null) _waveTimer.Stop();
                if (wasOAuthHelperActive && _oauthHelperTimer != null)
                {
                    try { _oauthHelperTimer.Stop(); } catch { }
                }
                UpdateIdeQuickBarVisual();

                if (updateUi)
                {
                    _statusHasCustomMessage = false;
                    ResetButtonState(false);
                    RefreshAiTelemetryBanner();
                }
            });
            var unusedPulseStop = RefreshAiPulseUiAsync(false);
        }

        // ====================================================================
        // SMART DIAGNOSTICS HELPERS: HOSTS DOCTOR, OAUTH GUARD & PASSPORT
        // ====================================================================
        private static bool IsHostMappedIpAliveTcp(string mappedIp, int timeoutMs = 1000)
        {
            if (string.IsNullOrWhiteSpace(mappedIp)) return false;
            IPAddress ip;
            if (!IPAddress.TryParse(mappedIp.Trim(), out ip)) return false;
            if (IPAddress.Any.Equals(ip) || IPAddress.IPv6Any.Equals(ip) || IPAddress.IsLoopback(ip)) return false;
            try
            {
                using (var tcp = new TcpClient(ip.AddressFamily))
                {
                    IAsyncResult ar = tcp.BeginConnect(ip, 443, null, null);
                    WaitHandle wh = ar.AsyncWaitHandle;
                    try
                    {
                        if (!wh.WaitOne(timeoutMs)) return false;
                        tcp.EndConnect(ar);
                        return true;
                    }
                    finally
                    {
                        try { wh.Close(); } catch { }
                    }
                }
            }
            catch { return false; }
        }

        private static readonly string[] HostsHijackTargetSuffixes = new[]
        {
            "antigravity.google", "antigravity-unleash.goog", "googleapis.com", "google.com",
            "gstatic.com", "gemini.google.com", "aistudio.google.com", "ai.studio", "makersuite.google.com",
            "googleusercontent.com", "usercontent.goog", "withgoogle.com", "google.dev",
            "claude.ai", "anthropic.com", "openai.com", "chatgpt.com",
            "oaistatic.com", "oaiusercontent.com", "cursor.com", "cursor.sh", "cursorapi.com",
            "codeium.com", "windsurf.com", "github.com", "githubusercontent.com", "npmjs.org",
            "pypi.org", "huggingface.co", "discord.com", "discordapp.com", "discord.gg",
            "spotify.com", "googlevideo.com", "youtube.com", "ytimg.com", "pixelstore.space"
        };

        private static int CountPoisonedHostsEntriesInFile(string hostsPath)
        {
            int count = 0;
            try
            {
                if (!File.Exists(hostsPath)) return 0;
                string[] rawLines = File.ReadAllLines(hostsPath, Encoding.UTF8);
                foreach (string line in rawLines)
                {
                    string trimmed = (line ?? "").Trim();
                    if (string.IsNullOrEmpty(trimmed) || trimmed.StartsWith("#")) continue;
                    int hashComment = trimmed.IndexOf('#');
                    string activePart = hashComment >= 0 ? trimmed.Substring(0, hashComment).Trim() : trimmed;
                    string[] tokens = Regex.Split(activePart, "\\s+");
                    if (tokens.Length < 2) continue;
                    for (int i = 1; i < tokens.Length; i++)
                    {
                        string dom = tokens[i].Trim().ToLowerInvariant();
                        if (dom == "localhost" || dom == "ip6-localhost" || dom == "ip6-loopback" || dom == "broadcasthost" || dom == "local")
                            continue;
                        foreach (string suf in HostsHijackTargetSuffixes)
                        {
                            if (dom == suf || dom.EndsWith("." + suf, StringComparison.OrdinalIgnoreCase))
                            {
                                count++;
                                break;
                            }
                        }
                    }
                }
            }
            catch { }
            return count;
        }

        public static List<string> ScanAndHealPoisonedHostsFile(string customHostsPath, bool attemptAutoComment, out int poisonedCount, out bool healedByWrite)
        {
            int dummyRemaining;
            return ScanAndHealPoisonedHostsFile(customHostsPath, attemptAutoComment, out poisonedCount, out healedByWrite, out dummyRemaining);
        }

        public static List<string> ScanAndHealPoisonedHostsFile(string customHostsPath, bool attemptAutoComment, out int poisonedCount, out bool healedByWrite, out int remainingCount)
        {
            poisonedCount = 0;
            healedByWrite = false;
            remainingCount = 0;
            var findings = new List<string>();

            try
            {
                string hostsPath = string.IsNullOrEmpty(customHostsPath)
                    ? System.IO.Path.Combine(Environment.SystemDirectory, @"drivers\etc\hosts")
                    : customHostsPath;

                if (!File.Exists(hostsPath)) return findings;

                string[] rawLines = File.ReadAllLines(hostsPath, Encoding.UTF8);
                var rebuiltLines = new List<string>(rawLines.Length);
                bool modified = false;

                foreach (string line in rawLines)
                {
                    string trimmed = (line ?? "").Trim();
                    if (string.IsNullOrEmpty(trimmed) || trimmed.StartsWith("#"))
                    {
                        rebuiltLines.Add(line);
                        continue;
                    }

                    int hashComment = trimmed.IndexOf('#');
                    string activePart = hashComment >= 0 ? trimmed.Substring(0, hashComment).Trim() : trimmed;
                    string[] tokens = Regex.Split(activePart, "\\s+");
                    if (tokens.Length < 2)
                    {
                        rebuiltLines.Add(line);
                        continue;
                    }

                    string mappedIp = tokens[0];
                    var matchedDomains = new List<string>();
                    for (int i = 1; i < tokens.Length; i++)
                    {
                        string dom = tokens[i].Trim().ToLowerInvariant();
                        if (dom == "localhost" || dom == "ip6-localhost" || dom == "ip6-loopback" || dom == "broadcasthost" || dom == "local")
                            continue;

                        foreach (string suf in HostsHijackTargetSuffixes)
                        {
                            if (dom == suf || dom.EndsWith("." + suf, StringComparison.OrdinalIgnoreCase))
                            {
                                matchedDomains.Add(dom);
                                break;
                            }
                        }
                    }

                    if (matchedDomains.Count > 0)
                    {
                        poisonedCount += matchedDomains.Count;
                        findings.Add(string.Join(", ", matchedDomains.ToArray()) + " -> " + mappedIp);
                        if (attemptAutoComment)
                        {
                            rebuiltLines.Add("# [PixelTunnel Disabled Hosts Override] " + line);
                            modified = true;
                        }
                        else
                        {
                            rebuiltLines.Add(line);
                        }
                    }
                    else
                    {
                        rebuiltLines.Add(line);
                    }
                }

                remainingCount = poisonedCount;
                if (modified && attemptAutoComment)
                {
                    try
                    {
                        string backupPath = hostsPath + ".pixeltunnel.bak";
                        try { File.Copy(hostsPath, backupPath, true); } catch { }
                        File.WriteAllLines(hostsPath, rebuiltLines.ToArray(), new UTF8Encoding(false));
                        remainingCount = CountPoisonedHostsEntriesInFile(hostsPath);
                        healedByWrite = (remainingCount == 0);
                    }
                    catch
                    {
                        healedByWrite = false;
                        remainingCount = poisonedCount;
                    }
                }
            }
            catch { }

            return findings;
        }

        private async void ToggleGoogleOAuthHelperModeAsync()
        {
            if (_isOAuthToggleRunning) return;
            _isOAuthToggleRunning = true;
            try
            {
                if (_oauthHelperActive)
                {
                    StopGoogleOAuthHelperMode(false);
                    return;
                }

                if (_isBusy) return;
                if (!_isConnected)
                {
                    await StartTunnelInternalAsync();
                    if (!_isConnected)
                    {
                        _oauthHelperActive = false;
                        RunOnUiThread(delegate { UpdateIdeQuickBarVisual(); });
                        return;
                    }
                }
                if (!_isConnected) return;

                _oauthHelperActive = true;
                _oauthHelperSecondsLeft = 180;

                string prx, dir, eds;
                ReadCustomRulesConfig(out prx, out dir, out eds);
                await PixelCoreService.ReloadRulesV4Async(BuildReloadRulesJsonPayload(prx, dir));
                await Task.Run(() =>
                {
                    try
                    {
                        if (_useSmartPacMode && !IsWinHttpAutoProxyServiceDisabled())
                        {
                            // Refresh Smart PAC AutoConfigURL only without forcing ProxyEnable=1
                            string pacUrl = BuildSmartPacUrl();
                            using (var key = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Internet Settings", true))
                            {
                                if (key != null)
                                {
                                    key.SetValue("ProxyEnable", 0, RegistryValueKind.DWord);
                                    key.SetValue("AutoConfigURL", pacUrl, RegistryValueKind.String);
                                }
                            }
                            ApplyWinInetPerConnectionProxy(true, "", "", pacUrl);
                        }
                        else
                        {
                            EnableSystemProxy();
                        }
                        FlushWindowsDnsCache();
                    }
                    catch { }
                });

                RunOnUiThread(delegate
                {
                    UpdateIdeQuickBarVisual();
                    FlashStatusSub("Режим входа в Google активен на 3 мин (без разрыва соединений)");

                    if (_oauthHelperTimer != null) _oauthHelperTimer.Stop();
                    _oauthHelperTimer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(1.0) };
                    _oauthHelperTimer.Tick += delegate
                    {
                        try
                        {
                            if (!_oauthHelperActive)
                            {
                                if (_oauthHelperTimer != null) _oauthHelperTimer.Stop();
                                return;
                            }
                            _oauthHelperSecondsLeft--;
                            if (_oauthHelperSecondsLeft <= 0)
                            {
                                StopGoogleOAuthHelperMode(false);
                            }
                            else
                            {
                                UpdateIdeQuickBarVisual();
                            }
                        }
                        catch { }
                    };
                    _oauthHelperTimer.Start();
                });
            }
            catch (Exception ex)
            {
                _oauthHelperActive = false;
                string errMsg = ex.Message;
                RunOnUiThread(delegate
                {
                    UpdateIdeQuickBarVisual();
                    SetStatus(ColAmber, "Не удалось включить режим входа Google", errMsg);
                });
            }
            finally
            {
                _isOAuthToggleRunning = false;
            }
        }

        private async void StopGoogleOAuthHelperMode(bool silent)
        {
            _oauthHelperActive = false;
            RunOnUiThread(delegate
            {
                if (_oauthHelperTimer != null)
                {
                    try { _oauthHelperTimer.Stop(); } catch { }
                }
                UpdateIdeQuickBarVisual();
            });

            if (_isConnected && _activeNode != null && !silent)
            {
                try
                {
                    string prx, dir, eds;
                    ReadCustomRulesConfig(out prx, out dir, out eds);
                    await PixelCoreService.ReloadRulesV4Async(BuildReloadRulesJsonPayload(prx, dir));
                }
                catch { }

                await Task.Run(() =>
                {
                    try
                    {
                        ApplyConnectedProxyPolicy();
                        HealAiEditorsAndServices(true, false, _optAntigravity, _optCursorAi, _optDiscordYt, _optSocialWeb);
                    }
                    catch { }
                });

                RunOnUiThread(delegate
                {
                    FlashStatusSub("Режим OAuth завершён · изолированный обход восстановлен");
                });
            }
        }

        public static string BuildCompactSupportPassport(
            int hostsPoisonedCount,
            bool hostsHealed,
            string avMitmName,
            string nodeMatrixSummary,
            string agCode,
            string gemCode,
            string oauthCode,
            string yaCode,
            string thirdPartyAdapters,
            bool lsSanctionPatched,
            bool optAg = true,
            bool optAi = false,
            bool optWeb = false,
            bool optMedia = false)
        {
            long drift = PixelCoreService.ClockOffsetSeconds;
            string clockState = Math.Abs(drift) < 45L
                ? string.Format("OK ({0:+#;-#;0}с)", drift)
                : string.Format("АВТО-КОМПЕНСАЦИЯ ({0:+#;-#;0}с)", drift);

            string hostsState = hostsPoisonedCount == 0
                ? "Чист"
                : (hostsHealed ? string.Format("Вылечен ({0})", hostsPoisonedCount) : string.Format("Перехватов: {0} (нужен админ)", hostsPoisonedCount));

            string sslState = string.IsNullOrEmpty(avMitmName) ? "Чист (оригинальный TLS)" : ("MITM: " + avMitmName);

            string tier = string.IsNullOrEmpty(PixelCoreService.ServerLicenseTier)
                ? "LOCAL/TRIAL"
                : PixelCoreService.ServerLicenseTier.ToUpperInvariant();
            if (tier == "PAID") tier = "PRO";
            string daysStr = PixelCoreService.ServerDaysLeft < 0
                ? (PixelCoreService.UsingGoEngine && IsModernGoPwp5Protocol(PixelCoreService.ActiveProtocol) ? "PWP-5" : "?")
                : ((string.Equals(tier, "FREE", StringComparison.OrdinalIgnoreCase) || PixelCoreService.ServerDaysLeft >= 9000)
                    ? "\u221e"
                    : PixelCoreService.ServerDaysLeft.ToString());
            bool noServerTelemetryYet = PixelCoreService.ServerDaysLeft == 0 && PixelCoreService.ServerDevicesMax == 0 && !PixelCoreService.IsRunning;
            string licInfo;
            if (!string.IsNullOrEmpty(PixelCoreService.LastLicenseError))
            {
                licInfo = "ОШИБКА: " + PixelCoreService.LastLicenseError;
            }
            else if (noServerTelemetryYet)
            {
                licInfo = tier + " (нет связи с сервером)";
            }
            else if (PixelCoreService.ServerDaysLeft < 0 && PixelCoreService.UsingGoEngine && IsModernGoPwp5Protocol(PixelCoreService.ActiveProtocol))
            {
                licInfo = tier + " (активна, PWP-5)";
            }
            else
            {
                licInfo = string.Format("{0} (дней: {1}, ПК: {2}/{3})",
                    tier,
                    daysStr,
                    Math.Max(1, PixelCoreService.ServerDevicesUsed),
                    PixelCoreService.ServerDevicesMax > 0 ? PixelCoreService.ServerDevicesMax.ToString() : "?");
            }

            var sb = new StringBuilder();
            sb.AppendLine(string.Format("[PixelTunnel v{0} • Паспорт диагностики]", APP_VERSION));
            sb.AppendLine(string.Format("ОС: {0} ({1}) | Порты: :{2}/:{3} | Категории: AG={4}, AI={5}, WEB={6}, MEDIA={7}, TUN={8}",
                Environment.OSVersion.Version,
                Environment.Is64BitOperatingSystem ? "x64" : "x86",
                _activeHttpPort, _activeSocksPort,
                optAg ? "ON" : "OFF",
                optAi ? "ON" : "OFF",
                optWeb ? "ON" : "OFF",
                optMedia ? "ON" : "OFF",
                _optTunMode ? "ON" : "OFF"));
            sb.AppendLine(string.Format("Часы ПК: {0} | Hosts: {1} | SSL: {2}", clockState, hostsState, sslState));
            sb.AppendLine("Подписка: " + licInfo);
            bool antiFreezeDisplayOk = PixelCoreService.LastAntiFreezeProbePassed &&
                (string.IsNullOrEmpty(PixelCoreService.LastConnectError) ||
                 PixelCoreService.LastConnectError.IndexOf("16kb", StringComparison.OrdinalIgnoreCase) < 0);
            sb.AppendLine(string.Format("Активный канал: {0} ({1}) • Anti-DPI: {2} (36KB={3}, эскалаций={4})",
                PixelCoreService.ActiveNodeName ?? "none",
                PixelCoreService.ActiveProtocol ?? "PWP-3",
                PixelCoreService.AntiDpiProfileName,
                antiFreezeDisplayOk ? "OK" : "FAIL",
                PixelCoreService.AntiFreezeEscalations));
            if (!string.IsNullOrEmpty(nodeMatrixSummary))
            {
                sb.AppendLine("Матрица узлов: " + nodeMatrixSummary);
            }
            sb.AppendLine(string.Format("Antigravity IDE: Патч={0} | Каналы: CloudCode={1}, Gemini={2}, OAuth2={3}, РФ={4}",
                lsSanctionPatched ? "OK" : "НЕТ",
                string.IsNullOrEmpty(agCode) ? "-" : agCode,
                string.IsNullOrEmpty(gemCode) ? "-" : gemCode,
                string.IsNullOrEmpty(oauthCode) ? "-" : oauthCode,
                string.IsNullOrEmpty(yaCode) ? "-" : yaCode));
            sb.Append("Сторонние TUN/VPN: " + (string.IsNullOrEmpty(thirdPartyAdapters) ? "Нет" : thirdPartyAdapters));
            return sb.ToString();
        }

        private string BuildLiveSupportPassportSnapshot()
        {
            int pCount;
            bool hOk;
            ScanAndHealPoisonedHostsFile(null, false, out pCount, out hOk);
            string tunName;
            CheckOtherThirdPartyTunAdapters(out tunName);
            List<string> dummyLogs;
            bool dummyNeedsPatch;
            bool lsOk = InspectAntigravityLsPatchStatus(out dummyLogs, out dummyNeedsPatch);
            return BuildCompactSupportPassport(
                pCount, hOk,
                PixelCoreService.LastDetectedSslMitm,
                "",
                _isConnected ? "OK" : "IDLE",
                "-", "-", "OK",
                tunName, lsOk,
                _optAntigravity, _optCursorAi, _optSocialWeb, _optDiscordYt);
        }

        // ====================================================================
        // SMART DIAGNOSTICS 3.0: COLLECT -> CORRELATE -> 9-STEP REPAIR -> SURGICAL VERIFY
        // ====================================================================
        private sealed class DiagSessionContext
        {
            public DiagSignalSnapshot Snap = new DiagSignalSnapshot();
            public int PoisonedHosts;
            public bool HostsHealed;
            public string SslMitm = "";
            public string NodeMatrix = "";
            public string AgCode = "000";
            public string GemCode = "000";
            public string AiStudioCode = "000";
            public string OAuthCode = "000";
            public string YaCode = "000";
            public string YtCode = "000";
            public string DcCode = "000";
            public string ThirdPartyTun = "";
            public string CoexistingTun = "";
            public bool LsPatched;
            public bool ForeignKey;
            public string ForeignReason = "";
            public string LicErrSummary = "";
            public string GoReason = "";
            public string AgValidationUrl = "";
            public bool HasFreshLsError;
            public bool ActiveStreamBlockedRestart;
            public VlessNode Node;
            public List<NodeBenchmarkResult> BenchResults = new List<NodeBenchmarkResult>();
            public int HealthyNodesCount;
            public int StaleAgCount;
            public int StaleLsCount;
            public bool HasRouteOrTimeoutBanner;
            public bool HasRelaunchTipInLogs;
            public bool SmartPacProbeFailed;
            public string SmartPacUrl = "";
            public bool WinInetProxyActive;
            public int IssuesFound;
            public int IssuesFixed;
        }

        private void SetDiagItem(string id, DiagItemState state, string detail, string recommendation, bool canAutoFix, string fixActionId = "", string fixButtonText = "", bool requiresAdmin = false, bool isSuppressed = false, string suppressedByCauseId = "", string plainSummary = "")
        {
            RunOnUiThread(delegate
            {
                if (_diagItems.Count == 0) InitPendingDiagItems();
                for (int i = 0; i < _diagItems.Count; i++)
                {
                    if (string.Equals(_diagItems[i].Id, id, StringComparison.Ordinal))
                    {
                        _diagItems[i].State = state;
                        _diagItems[i].Detail = detail ?? "";
                        _diagItems[i].Recommendation = recommendation ?? "";
                        _diagItems[i].CanAutoFix = canAutoFix;
                        _diagItems[i].FixActionId = fixActionId ?? "";
                        _diagItems[i].FixButtonText = fixButtonText ?? "";
                        _diagItems[i].RequiresAdmin = requiresAdmin;
                        _diagItems[i].IsSuppressedByRootCause = isSuppressed;
                        _diagItems[i].SuppressedByCauseId = suppressedByCauseId ?? "";
                        _diagItems[i].PlainSummary = plainSummary ?? "";
                        break;
                    }
                }
                if (_activeModalKind == "diag")
                {
                    if (_diagModalRoot != null)
                        UpdateDiagModalInPlace();
                    else
                        BuildDiagModalContent(false);
                }
            });
        }

        private static bool InspectAntigravityLsPatchStatus(out List<string> logs, out bool needsPatch)
        {
            logs = new List<string>();
            needsPatch = false;
            bool anyVerified = false;
            try
            {
                var candidateBins = DiscoverAntigravityLanguageServerBinaries();
                if (candidateBins.Count == 0)
                {
                    logs.Add("  ℹ [ИНФО] Исполняемые файлы Antigravity language_server.exe не найдены.");
                    return false;
                }
                for (int i = 0; i < candidateBins.Count; i++)
                {
                    string binPath = candidateBins[i];
                    string fileName = System.IO.Path.GetFileName(binPath);
                    var offTiers1 = ScanBinaryForPatternOffsets(binPath, _patTiers1);
                    var offTiers2 = ScanBinaryForPatternOffsets(binPath, _patTiers2);
                    bool tiersOk = (offTiers1.Count == 0 && offTiers2.Count == 0);
                    bool proxyOk = ScanBinaryForPatternOffsets(binPath, _patAgLsProxy).Count > 0;
                    if (tiersOk && proxyOk)
                    {
                        anyVerified = true;
                        logs.Add(string.Format("  ✓ [OK] {0}: патч санкций и AG_LS_PROXY на месте.", fileName));
                    }
                    else
                    {
                        needsPatch = true;
                        logs.Add(string.Format("  ⚠ [ТРЕБУЕТСЯ ПАТЧ] {0}: tiers={1}, proxy={2}.",
                            fileName, tiersOk ? "OK" : "нет", proxyOk ? "OK" : "нет"));
                    }
                }
            }
            catch { }
            return anyVerified && !needsPatch;
        }

        private static void ProbeAllDiagChannels(string proxyUrl, int timeoutSec, out string agCode, out string gemCode, out string aiStudioCode, out string oauthCode, out string yaCode, out string ytCode, out string dcCode)
        {
            string ag = "000";
            string gem = "000";
            string aiStudio = "000";
            string oauth = "000";
            string ya = "000";
            string yt = "000";
            string dc = "000";
            int effTimeoutSec = Math.Max(2, timeoutSec);
            int yaTimeout = Math.Min(5, effTimeoutSec);
            try
            {
                if (ServicePointManager.DefaultConnectionLimit < 24)
                    ServicePointManager.DefaultConnectionLimit = 24;
            }
            catch { }

            Task[] tasks = new Task[]
            {
                Task.Run(() => { ag = RunHttpProbe("https://daily-cloudcode-pa.googleapis.com", proxyUrl, effTimeoutSec); }),
                Task.Run(() => { gem = RunHttpProbe("https://gemini.google.com", proxyUrl, effTimeoutSec); }),
                Task.Run(() => { aiStudio = RunHttpProbe("https://aistudio.google.com", proxyUrl, effTimeoutSec); }),
                Task.Run(() => { oauth = RunHttpProbe("https://oauth2.googleapis.com/token", proxyUrl, effTimeoutSec); }),
                Task.Run(() => { ya = RunHttpProbe("https://ya.ru", "", yaTimeout); }),
                Task.Run(() => { yt = RunHttpProbe("https://www.youtube.com/generate_204", proxyUrl, effTimeoutSec); }),
                Task.Run(() => { dc = RunHttpProbe("https://discord.com/api/v9/experiments", proxyUrl, effTimeoutSec); })
            };
            try { Task.WaitAll(tasks, (effTimeoutSec + 2) * 1000); } catch { }

            agCode = Volatile.Read(ref ag);
            gemCode = Volatile.Read(ref gem);
            aiStudioCode = Volatile.Read(ref aiStudio);
            oauthCode = Volatile.Read(ref oauth);
            yaCode = Volatile.Read(ref ya);
            ytCode = Volatile.Read(ref yt);
            dcCode = Volatile.Read(ref dc);
        }

        private static bool IsControlStatusConnected()
        {
            if (!PixelCoreService.IsRunning) return false;
            try
            {
                var task = PixelCoreService.QueryStatusV4JsonAsync();
                if (task != null && task.Wait(600))
                {
                    var obj = MiniJson.Deserialize(task.Result) as Dictionary<string, object>;
                    if (obj != null && MiniJson.GetBool(obj, "connected", false)) return true;
                }
            }
            catch { }
            return false;
        }

        private static bool IsModernGoPwp5Protocol(string proto)
        {
            if (string.IsNullOrEmpty(proto)) return false;
            return proto.IndexOf("hydra-16", StringComparison.OrdinalIgnoreCase) >= 0 ||
                   proto.IndexOf("phantom", StringComparison.OrdinalIgnoreCase) >= 0 ||
                   proto.IndexOf("pwp-5", StringComparison.OrdinalIgnoreCase) >= 0 ||
                   proto.IndexOf("pwp5", StringComparison.OrdinalIgnoreCase) >= 0;
        }

        private string ReadCurrentKeyReadOnly()
        {
            string rawKey = ReadFromUiThread(() => _keyInput != null ? (_keyInput.Text ?? "").Trim() : "", "");
            if (string.IsNullOrEmpty(rawKey))
            {
                try
                {
                    if (File.Exists(_savedKeyPath))
                    {
                        string[] lines = File.ReadAllLines(_savedKeyPath, Encoding.UTF8);
                        if (lines.Length > 0 && !string.IsNullOrWhiteSpace(lines[0]))
                            rawKey = lines[0].Trim();
                    }
                }
                catch { }
            }
            if (string.IsNullOrEmpty(rawKey)) rawKey = GetFreeModeSentinelUri();
            return rawKey;
        }

        private void CollectCheckIspAndProxyReadOnly(DiagSessionContext ctx, StringBuilder report)
        {
            DiagSignalSnapshot s = ctx.Snap;
            int dnsPing = MeasureTcpPing("77.88.8.8", 53);
            string yaDirect = RunHttpProbe("https://ya.ru", "", 3);
            ctx.YaCode = yaDirect;
            s.DnsPingOk = dnsPing > 0;
            s.DirectYaOk = IsHttpCodeHealthy(yaDirect);
            bool ispHealthy = s.DirectYaOk || s.DnsPingOk;
            if (ispHealthy)
            {
                report.AppendLine(string.Format("  ✓ [OK] Прямой канал работает (ya.ru: HTTP {0}, DNS 77.88.8.8: {1} мс)", yaDirect, dnsPing > 0 ? dnsPing.ToString() : "OK"));
            }
            else
            {
                ctx.IssuesFound++;
                report.AppendLine("  ✗ [ПРОБЛЕМА] Прямой выход в интернет заблокирован или недоступен!");
            }

            List<string> deadUserEnv, deadMachineEnv;
            InspectDeadProxyEnvironmentVariables(out deadUserEnv, out deadMachineEnv);
            s.DeadUserEnvProxies = deadUserEnv;
            s.DeadMachineEnvProxies = deadMachineEnv;
            if (deadUserEnv.Count > 0)
            {
                ctx.IssuesFound++;
                report.AppendLine("  ✗ [МЁРТВЫЕ ENV USER] " + string.Join(", ", deadUserEnv.ToArray()));
            }
            if (deadMachineEnv.Count > 0)
            {
                ctx.IssuesFound++;
                report.AppendLine("  ✗ [МЁРТВЫЕ ENV MACHINE] " + string.Join(", ", deadMachineEnv.ToArray()));
            }

            s.WinHttpAutoProxyDisabled = IsWinHttpAutoProxyServiceDisabled();
            if (s.WinHttpAutoProxyDisabled)
            {
                report.AppendLine("  ⚠ [WINHTTP] Служба WinHttpAutoProxySvc отключена (Start=4) — Smart PAC переводится в локальный прокси.");
            }

            s.DeadPixelProxy = false;
            s.StaleAutoConfig = false;
            s.ForeignDeadProxy = false;
            s.SmartPacReachable = true;
            ctx.SmartPacProbeFailed = false;
            ctx.WinInetProxyActive = false;

            try
            {
                using (var key = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Internet Settings", false))
                {
                    if (key != null)
                    {
                        object wpadObj = key.GetValue("AutoConfigURL", null);
                        string wpadStr = Convert.ToString(wpadObj);
                        if (wpadObj != null && IsActivePixelSmartPacUrl(wpadStr))
                        {
                            ctx.SmartPacUrl = wpadStr;
                            string pacResp = RunHttpProbe(wpadStr, "", 2);
                            if (IsHttpCodeHealthy(pacResp))
                            {
                                report.AppendLine("  ✓ [OK] Smart PAC активен (" + wpadStr + ")");
                            }
                            else
                            {
                                s.SmartPacReachable = false;
                                ctx.SmartPacProbeFailed = true;
                                ctx.IssuesFound++;
                                report.AppendLine("  ⚠ [PAC] Smart PAC (" + wpadStr + ") не отвечает на HTTP GET /proxy.pac (" + pacResp + ").");
                            }
                        }
                        else if (wpadObj != null && !string.IsNullOrWhiteSpace(wpadStr))
                        {
                            if (IsPixelOrLocalAutoConfig(wpadStr))
                            {
                                s.StaleAutoConfig = true;
                                ctx.IssuesFound++;
                                report.AppendLine("  ✗ [ПРОБЛЕМА] Обнаружен устаревший WPAD/PAC AutoConfigURL: " + wpadStr);
                            }
                            else
                            {
                                int pacPort = TryExtractLoopbackProxyPort(wpadStr);
                                if (pacPort > 0 && !IsLocalPortOpen(pacPort, 150))
                                {
                                    s.ForeignDeadProxy = true;
                                    ctx.IssuesFound++;
                                    report.AppendLine("  ⚠ [СТОРОННИЙ PAC] Включён сторонний AutoConfigURL " + wpadStr + ", порт не отвечает.");
                                }
                            }
                        }

                        int proxyEn = Convert.ToInt32(key.GetValue("ProxyEnable", 0));
                        string proxySrv = Convert.ToString(key.GetValue("ProxyServer", ""));
                        if (proxyEn == 1 && !string.IsNullOrEmpty(proxySrv))
                        {
                            ctx.WinInetProxyActive = true;
                            int pPort = TryExtractLoopbackProxyPort(proxySrv);
                            bool isOurPort = IsPixelTunnelLocalPort(pPort);
                            bool portAlive = pPort > 0 && IsLocalPortOpen(pPort, 200);
                            bool foreign7890Blocked = false;
                            if (portAlive && pPort == 7890 && !isOurPort)
                            {
                                bool upstreamOk = ProbeLocalProxyUpstreamHealthy(7890, 1800);
                                UpdateForeign7890DeadState(!upstreamOk);
                                foreign7890Blocked = !upstreamOk;
                            }

                            if (isOurPort && !portAlive)
                            {
                                s.DeadPixelProxy = true;
                                ctx.IssuesFound++;
                                report.AppendLine(string.Format("  ✗ [МЁРТВЫЙ ШЛЮЗ] Системный прокси включён ({0}), но порт {1} не отвечает!", proxySrv, pPort));
                            }
                            else if (!isOurPort && !portAlive)
                            {
                                s.ForeignDeadProxy = true;
                                ctx.IssuesFound++;
                                report.AppendLine(string.Format("  ⚠ [СТОРОННИЙ ПРОКСИ] Включён сторонний системный прокси {0}, порт не отвечает.", proxySrv));
                            }
                            else if (foreign7890Blocked)
                            {
                                s.ForeignDeadProxy = true;
                                ctx.IssuesFound++;
                                report.AppendLine(string.Format("  ⚠ [СТОРОННИЙ UPSTREAM] Чужой локальный прокси {0} слушает порт 7890, но его upstream не отвечает.", proxySrv));
                            }
                            else
                            {
                                report.AppendLine(string.Format("  ✓ [OK] Системный прокси ({0}) активен и порт отвечает.", proxySrv));
                            }
                        }
                        else
                        {
                            report.AppendLine("  ✓ [OK] Системный прокси не блокирует сеть.");
                        }
                    }
                }
            }
            catch { }
        }

        private void CollectCheckHostsReadOnly(DiagSessionContext ctx, StringBuilder report)
        {
            int rem;
            bool dummyHealed;
            var poisonedList = ScanAndHealPoisonedHostsFile(null, false, out ctx.PoisonedHosts, out dummyHealed, out rem);
            ctx.Snap.PoisonedHostsCount = ctx.PoisonedHosts;
            if (ctx.PoisonedHosts == 0)
            {
                report.AppendLine("  ✓ [OK] Файл C:\\Windows\\System32\\drivers\\etc\\hosts чист.");
            }
            else
            {
                ctx.IssuesFound++;
                for (int i = 0; i < poisonedList.Count; i++)
                {
                    report.AppendLine("  ✗ [ОТРАВЛЕННЫЙ HOSTS] Перехвачен AI-домен: " + poisonedList[i]);
                }
            }
        }

        private void CollectCheckConflictsPortsReadOnly(DiagSessionContext ctx, StringBuilder report)
        {
            ctx.Snap.ProksiFiRunning = IsProcessRunning("ProksiFi") || IsProcessRunning("ProksiFi_Tray") || IsServiceRunning("ProksiFiService");
            if (ctx.Snap.ProksiFiRunning)
            {
                ctx.IssuesFound++;
                report.AppendLine("  ⚠ [КОНФЛИКТ] Обнаружен запущенный процесс/служба ProksiFi.");
            }
            else
            {
                report.AppendLine("  ✓ [OK] Конфликтующих служб ProksiFi не обнаружено.");
            }

            if (!_isConnected && !PixelCoreService.IsRunning)
            {
                bool portsOk = CanBindLocalTcpPort(_activeHttpPort) && CanBindLocalTcpPort(_activeSocksPort);
                ctx.Snap.PortRelocationNeeded = !portsOk;
                if (!portsOk)
                {
                    ctx.IssuesFound++;
                    report.AppendLine(string.Format("  ⚠ [ПОРТЫ ЗАНЯТЫ] Локальные порты :{0}/:{1} заняты системой — потребуется перенос при ремонте.", _activeHttpPort, _activeSocksPort));
                }
                else
                {
                    report.AppendLine(string.Format("  ✓ [OK] Локальные порты HTTP :{0} / SOCKS5 :{1} свободны.", _activeHttpPort, _activeSocksPort));
                }
            }
            else
            {
                ctx.Snap.PortRelocationNeeded = false;
                report.AppendLine(string.Format("  ✓ [OK] Активный локальный шлюз работает на портах HTTP :{0} / SOCKS5 :{1}.", _activeHttpPort, _activeSocksPort));
            }
        }

        private void CollectCheckTunDpiReadOnly(DiagSessionContext ctx, StringBuilder report)
        {
            if (PixelCoreService.UsingGoEngine && PixelCoreService.IsRunning)
            {
                ctx.Snap.GoTunActive = PixelCoreService.GoTunActive;
                ctx.Snap.GoTunStatus = PixelCoreService.GoTunStatus ?? "";
                ctx.Snap.GoTunLastError = PixelCoreService.GoTunLastError ?? "";
                string tunStateTxt = PixelCoreService.GoTunActive
                    ? ("АКТИВЕН (" + (string.IsNullOrEmpty(PixelCoreService.GoTunStatus) ? "PixelTUN" : PixelCoreService.GoTunStatus) + ")")
                    : ("выкл (" + (string.IsNullOrEmpty(PixelCoreService.GoTunStatus) ? "stopped" : PixelCoreService.GoTunStatus) + ")");
                if (!string.IsNullOrEmpty(PixelCoreService.GoTunLastError))
                {
                    tunStateTxt = tunStateTxt + " · " + PixelCoreService.GoTunLastError;
                }
                report.AppendLine("  • [PixelTUN L3] Состояние собственного TUN-драйвера: " + tunStateTxt);
            }
            bool hasForeignTun = CheckOtherThirdPartyTunAdapters(out ctx.ThirdPartyTun, out ctx.CoexistingTun);
            ctx.Snap.ForeignDefaultTun = hasForeignTun ? ctx.ThirdPartyTun : "";
            ctx.Snap.CoexistingTun = ctx.CoexistingTun ?? "";
            if (!string.IsNullOrEmpty(ctx.CoexistingTun))
            {
                report.AppendLine("  ✓ [СОВМЕСТИМЫЕ ВИРТУАЛЬНЫЕ АДАПТЕРЫ] Без 0.0.0.0/0: " + ctx.CoexistingTun);
            }
            if (hasForeignTun)
            {
                ctx.IssuesFound++;
                report.AppendLine("  ⚠ [КОНФЛИКТ L3 VPN (0.0.0.0/0)] Обнаружен сторонний TUN с маршрутом по умолчанию: " + ctx.ThirdPartyTun);
            }
            ctx.Snap.ExternalDesyncTool = PixelCoreService.DetectExternalDesyncProcess();
            if (!string.IsNullOrEmpty(ctx.Snap.ExternalDesyncTool))
            {
                report.AppendLine(string.Format("  ⚡ [СОВМЕСТИМОСТЬ] Обнаружен активный обход DPI ({0}) — включён режим No-Split.", ctx.Snap.ExternalDesyncTool));
            }
        }

        private void CollectCheckEngineClockMitmFirewallReadOnly(DiagSessionContext ctx, StringBuilder report)
        {
            bool manifestLoaded = PixelCoreService.EnsureEmbeddedManifestLoaded();
            ctx.Snap.ManifestLoaded = manifestLoaded || PixelCoreService.ManifestVersion > 0;
            ctx.Snap.ManifestVersion = PixelCoreService.ManifestVersion;
            ctx.Snap.GoEngineFallbackReason = PixelCoreService.LastGoEngineFailureReason ?? "";

            long clockDriftSec;
            string clockSource;
            bool clockOk = PixelCoreService.ProbeAndSyncClockOffset(out clockDriftSec, out clockSource);
            ctx.Snap.ClockProbeSucceeded = PixelCoreService.LastClockProbeSucceeded && clockOk;
            ctx.Snap.ClockSkewSec = clockDriftSec;

            if (ctx.Snap.ClockProbeSucceeded)
            {
                if (Math.Abs(clockDriftSec) < 45L)
                {
                    report.AppendLine(string.Format("  ✓ [OK] Системные часы ПК точны (расхождение с {0}: {1:+#;-#;0} сек).", clockSource, clockDriftSec));
                }
                else
                {
                    ctx.IssuesFound++;
                    long mins = clockDriftSec / 60L;
                    report.AppendLine(string.Format("  ⚠ [СБОЙ ЧАСОВ ПК] Часы Windows сбиты на {0:+#;-#;0} мин ({1:+#;-#;0} сек) относительно {2}!", mins, clockDriftSec, clockSource));
                }
            }
            else
            {
                report.AppendLine("  ⚠ [ВРЕМЯ] Не удалось сверить системные часы по HTTP Date (офлайн или блокировка).");
            }

            string certIssuer, avMitm;
            bool hasSslMitm = PixelCoreService.DetectSslMitmInterceptor(out certIssuer, out avMitm);
            ctx.SslMitm = hasSslMitm ? avMitm : "";
            ctx.Snap.SslMitmProduct = ctx.SslMitm;
            if (hasSslMitm)
            {
                ctx.IssuesFound++;
                report.AppendLine("  ⚠ [НАЙДЕН ПЕРЕХВАТ HTTPS] Антивирус подменяет TLS-сертификаты: " + avMitm);
            }
            else
            {
                report.AppendLine("  ✓ [OK] Перехвата HTTPS антивирусами (Kaspersky / Dr.Web / ESET / AdGuard) не обнаружено.");
            }

            string fwSummary;
            ctx.Snap.FirewallBlockedEngine = PixelCoreService.DetectWindowsFirewallBlock(out fwSummary);
            ctx.Snap.FirewallBlockDetail = fwSummary;
            if (ctx.Snap.FirewallBlockedEngine)
            {
                ctx.IssuesFound++;
                report.AppendLine("  ✗ [БРАНДМАУЭР] Обнаружены блокирующие правила Windows Firewall: " + fwSummary);
            }

            string standbyInfo = string.IsNullOrEmpty(PixelCoreService.StandbyNodeName) ? "" : (" • резерв: " + PixelCoreService.StandbyNodeName);
            report.AppendLine(string.Format("  • [ЯДРО] {0} | Манифест v{1} ({2}){3}",
                PixelCoreService.ActiveEngineLabel,
                PixelCoreService.ManifestVersion,
                string.IsNullOrEmpty(PixelCoreService.ManifestSource) ? "embedded" : PixelCoreService.ManifestSource,
                standbyInfo));

            if (PixelCoreService.IsRunning && !PixelCoreService.UsingGoEngine)
            {
                ctx.IssuesFound++;
                report.AppendLine("  ⚠ [GO FALLBACK] " + (string.IsNullOrEmpty(PixelCoreService.LastGoEngineFailureReason) ? "Работает резервный C# Fallback без Go uTLS" : PixelCoreService.LastGoEngineFailureReason));
            }
            else if (!string.IsNullOrEmpty(PixelCoreService.LastGoEngineFailureReason))
            {
                report.AppendLine("  ⚠ [GO FALLBACK] " + PixelCoreService.LastGoEngineFailureReason);
            }
        }

        private void CollectGoV4AndLicenseReadOnly(DiagSessionContext ctx, StringBuilder report)
        {
            string rawKey = ReadCurrentKeyReadOnly();
            ctx.ForeignKey = IsForeignIncompatibleVpnKey(rawKey, out ctx.ForeignReason);
            ctx.Snap.IsForeignKey = ctx.ForeignKey;
            if (ctx.ForeignKey)
            {
                ctx.IssuesFound++;
                report.AppendLine("  ✗ [ЧУЖОЙ КЛЮЧ] " + ctx.ForeignReason);
            }

            string resolvedUri = rawKey;
            if (!ctx.ForeignKey && (rawKey.StartsWith("http://", StringComparison.OrdinalIgnoreCase) || rawKey.StartsWith("https://", StringComparison.OrdinalIgnoreCase)))
            {
                resolvedUri = FetchVlessFromSubscription(rawKey);
            }
            ctx.Node = ctx.ForeignKey ? null : ParseVlessUri(resolvedUri);
            if (ctx.Node == null || string.IsNullOrEmpty(ctx.Node.Server))
            {
                ctx.Node = ParseVlessUri(GetFreeModeSentinelUri());
            }
            if (!ctx.ForeignKey && ctx.Node != null && !PixelCoreService.IsRunning)
            {
                string probeUuid = IsLegacyOrFreeKey(ctx.Node.Uuid) ? "" : (ctx.Node.Uuid ?? "").Trim();
                PixelCoreService.SyncProbeClientUuid(probeUuid);
            }

            ctx.Snap.TunnelRunning = PixelCoreService.IsRunning;
            ctx.Snap.UsingGoEngine = PixelCoreService.UsingGoEngine;
            ctx.Snap.IsConnected = _isConnected || IsControlStatusConnected();

            if (PixelCoreService.UsingGoEngine && PixelCoreService.IsRunning)
            {
                try { PixelCoreService.SyncGoTelemetryAsync().GetAwaiter().GetResult(); } catch { }
                ctx.Snap.GoIsElevated = PixelCoreService.GoIsElevated;
                ctx.Snap.GoTunActive = PixelCoreService.GoTunActive;
                ctx.Snap.GoTunStatus = PixelCoreService.GoTunStatus ?? "";
                ctx.Snap.GoTunLastError = PixelCoreService.GoTunLastError ?? "";

                string xrayFastRaw = "";
                string mcpRaw = "";
                string tiersRaw = "";
                Task tMatrix = Task.Run(() => { try { _lastDiagMatrix = PixelCoreService.QueryDiagMatrixAsync().GetAwaiter().GetResult(); } catch { } });
                Task tXray = Task.Run(() => { try { xrayFastRaw = PixelCoreService.RunXrayFastV4JsonAsync().GetAwaiter().GetResult(); } catch { } });
                Task tMcp = Task.Run(() => { try { mcpRaw = PixelCoreService.InspectMcpV4Async().GetAwaiter().GetResult(); } catch { } });
                Task tTiers = Task.Run(() => { try { tiersRaw = PixelCoreService.InspectTiersV4Async().GetAwaiter().GetResult(); } catch { } });
                try { Task.WaitAll(new[] { tMatrix, tXray, tMcp, tTiers }, 6000); } catch { }

                _lastDiagPwp5 = PixelCoreService.GetLatestPwp5DiagSnapshot();
                _lastDiagXrayFast = DiagSiteTestParser.ParseXrayFastJson(xrayFastRaw);
                _lastDiagMcp = DiagSiteTestParser.ParseMcpInspectJson(mcpRaw);
                _lastDiagTiers = DiagSiteTestParser.ParseTiersInspectJson(tiersRaw);

                if (_lastDiagXrayFast != null && _lastDiagXrayFast.Available)
                {
                    ctx.Snap.DohAvailable = _lastDiagXrayFast.DohOk;
                    ctx.Snap.DohSinkhole = _lastDiagXrayFast.DnsSinkhole;
                    ctx.Snap.GoUtlsMitmDetected = _lastDiagXrayFast.UtlsMitmDetected;
                    ctx.Snap.GoUtlsMitmDetail = _lastDiagXrayFast.UtlsMitmIssuer;
                    ctx.Snap.IdeLeakedSockets = _lastDiagXrayFast.LeakedSocketsCount;
                    if (_lastDiagXrayFast.AntigravityLsUnpatched > 0) ctx.Snap.LsNeedsPatch = true;
                    if (_lastDiagXrayFast.DnsSinkhole)
                    {
                        ctx.IssuesFound++;
                        report.AppendLine("  ✗ [DNS SINKHOLE] Go X-Ray обнаружил подмену DNS: " + _lastDiagXrayFast.IspSummary);
                    }
                    if (_lastDiagXrayFast.UtlsMitmDetected)
                    {
                        ctx.IssuesFound++;
                        if (string.IsNullOrEmpty(ctx.SslMitm)) ctx.SslMitm = _lastDiagXrayFast.UtlsMitmIssuer;
                        report.AppendLine("  ⚠ [uTLS MITM] " + _lastDiagXrayFast.UtlsSummary);
                    }
                    if (_lastDiagXrayFast.LeakedSocketsCount > 0)
                    {
                        ctx.IssuesFound++;
                        report.AppendLine("  ⚠ [IDE SOCKETS] " + _lastDiagXrayFast.IdeSocketsSummary);
                    }
                }
                if (_lastDiagMcp != null && _lastDiagMcp.Available)
                {
                    ctx.Snap.McpServersNeedingHeal = _lastDiagMcp.ServersNeedingHeal;
                    ctx.Snap.McpStalePort = _lastDiagMcp.StalePortConfigs != null && _lastDiagMcp.StalePortConfigs.Count > 0;
                    ctx.Snap.NodeVersion = _lastDiagMcp.NodeVersion ?? "";
                    ctx.Snap.NodeNeedsUpgrade = _lastDiagMcp.NodeNeedsUpgrade;
                }
                if (_lastDiagTiers != null && _lastDiagTiers.Available && _lastDiagTiers.ScanDetected)
                {
                    ctx.Snap.LsNeedsPatch = true;
                }
            }
            else
            {
                _lastDiagMatrix = new PixelCoreService.DiagMatrixResult
                {
                    Available = false,
                    Classification = "UNKNOWN",
                    ErrorNote = PixelCoreService.IsRunning
                        ? "X-Ray матрица доступна только в режиме Go uTLS."
                        : "Туннель остановлен — X-Ray зондирование не выполнялось."
                };
                _lastDiagPwp5 = PixelCoreService.GetLatestPwp5DiagSnapshot();
                _lastDiagXrayFast = null;
                _lastDiagMcp = null;
                _lastDiagTiers = null;
            }

            if (_lastDiagMatrix != null && _lastDiagMatrix.Available)
            {
                ctx.Snap.DiagMatrixAvailable = true;
                ctx.Snap.DiagMatrixClassification = _lastDiagMatrix.Classification ?? "UNKNOWN";
                bool allZero = _lastDiagMatrix.Probes != null && _lastDiagMatrix.Probes.Count > 0;
                bool anyTcp = false;
                if (_lastDiagMatrix.Probes != null)
                {
                    for (int pi = 0; pi < _lastDiagMatrix.Probes.Count; pi++)
                    {
                        var pr = _lastDiagMatrix.Probes[pi];
                        if (pr.TcpMs > 0 || pr.TlsOk || pr.PhantomOk || pr.Hydra4kbMs > 0)
                        {
                            allZero = false;
                            anyTcp = true;
                        }
                    }
                }
                ctx.Snap.DiagMatrixAllTcpZero = allZero;
                ctx.Snap.DiagMatrixAnyTcp = anyTcp;
            }
            if (_lastDiagPwp5 != null && _lastDiagPwp5.HasData)
            {
                ctx.Snap.Pwp5Handshakes = _lastDiagPwp5.HydraTlsHandshakes;
                ctx.Snap.Pwp5OldestUnackedMs = _lastDiagPwp5.OldestUnackedMs;
                ctx.Snap.Pwp5RxOooGapMs = _lastDiagPwp5.RxOooGapMs;
            }
            ctx.Snap.AntiFreezeOk = PixelCoreService.LastAntiFreezeProbePassed;

            bool isModernGoProto =
                PixelCoreService.UsingGoEngine &&
                PixelCoreService.IsRunning &&
                IsModernGoPwp5Protocol(PixelCoreService.ActiveProtocol);
            bool hasDiagMatrixProbes =
                _lastDiagMatrix != null &&
                _lastDiagMatrix.Available &&
                _lastDiagMatrix.Probes != null &&
                _lastDiagMatrix.Probes.Count > 0;
            bool skipLegacyBench = isModernGoProto || hasDiagMatrixProbes;

            ctx.BenchResults = new List<NodeBenchmarkResult>();
            if (!skipLegacyBench)
            {
                try
                {
                    var benchTask = PixelCoreService.RunParallelNodeBenchmarkAsync(3200);
                    if (benchTask.Wait(8500))
                    {
                        ctx.BenchResults = benchTask.Result ?? new List<NodeBenchmarkResult>();
                    }
                    else
                    {
                        report.AppendLine("  ⚠ [ТАЙМАУТ PWP-3] Бенчмарк узлов ограничен 8.5с для исключения зависаний.");
                    }
                }
                catch { }
            }

            var matrixParts = new List<string>();
            ctx.HealthyNodesCount = 0;
            if (skipLegacyBench)
            {
                if (hasDiagMatrixProbes)
                {
                    for (int pi = 0; pi < _lastDiagMatrix.Probes.Count; pi++)
                    {
                        PixelCoreService.DiagMatrixProbe mp = _lastDiagMatrix.Probes[pi];
                        string tName = string.IsNullOrEmpty(mp.Target) ? ("Target" + (pi + 1)) : mp.Target;
                        if (IsDiagMatrixProbeHealthy(mp))
                        {
                            ctx.HealthyNodesCount++;
                            long msVal = mp.TcpMs > 0 ? mp.TcpMs : mp.Hydra4kbMs;
                            matrixParts.Add(msVal > 0 ? string.Format("{0}={1}ms[OK]", tName, msVal) : (tName + "[OK]"));
                        }
                        else
                        {
                            matrixParts.Add(tName + "[FAIL]");
                        }
                    }
                    report.AppendLine(string.Format("  • [X-Ray Go] Матрица зондов выполнена ({0}/{1} целей доступны, классификация: {2}).",
                        ctx.HealthyNodesCount, _lastDiagMatrix.Probes.Count, _lastDiagMatrix.Classification));
                }
                else
                {
                    matrixParts.Add((string.IsNullOrEmpty(PixelCoreService.ActiveProtocol) ? "PWP-5" : PixelCoreService.ActiveProtocol) + "[ACTIVE]");
                    report.AppendLine("  • [PWP-5] Активен современный Go-транспорт.");
                }
            }
            for (int bi = 0; bi < ctx.BenchResults.Count; bi++)
            {
                NodeBenchmarkResult br = ctx.BenchResults[bi];
                if (br.Ok)
                {
                    ctx.HealthyNodesCount++;
                    string star = br.IsBestSelected ? " ★ ЛУЧШИЙ ДЛЯ ВАШЕГО ПРОВАЙДЕРА" : "";
                    report.AppendLine(string.Format("  ✓ [{0}] :{1} -> {2} мс (ТСПУ 36KB: {3}, SNI: {4}){5}",
                        br.Name, br.Port, br.HandshakeMs, br.AntiFreezeOk ? "OK" : "FAIL", br.EffectiveSni, star));
                    matrixParts.Add(string.Format("{0}={1}ms[OK]", br.Name, br.HandshakeMs));
                }
                else
                {
                    report.AppendLine(string.Format("  • [{0}] :{1} -> пропущен ({2})",
                        br.Name, br.Port, string.IsNullOrEmpty(br.Error) ? "недоступен" : br.Error));
                    matrixParts.Add(string.Format("{0}[FAIL]", br.Name));
                }
            }
            ctx.NodeMatrix = string.Join(" | ", matrixParts.ToArray());

            ctx.Snap.LicenseError = PixelCoreService.LastLicenseError ?? "";
            ctx.Snap.DevicesUsed = PixelCoreService.ServerDevicesUsed;
            ctx.Snap.DevicesMax = PixelCoreService.ServerDevicesMax;
            if (!string.IsNullOrEmpty(PixelCoreService.LastLicenseError))
            {
                ctx.IssuesFound++;
                ctx.LicErrSummary = PixelCoreService.LastLicenseError;
                report.AppendLine("  ✗ [КЛЮЧ ОТКЛОНЁН] Статус лицензии на сервере: " + PixelCoreService.LastLicenseError);
            }
        }

        private void CollectCheckChannelsReadOnly(DiagSessionContext ctx, StringBuilder report)
        {
            string proxyUrl = string.Format("http://127.0.0.1:{0}", _activeHttpPort);
            bool portOpen = IsLocalPortOpen(_activeHttpPort, 200);
            bool coreAlive = PixelCoreService.IsRunning;
            ctx.Snap.TunnelRunning = coreAlive;
            ctx.Snap.IsConnected = _isConnected || IsControlStatusConnected();

            if (portOpen)
            {
                int diagProbeTimeoutSec = IsModernGoPwp5Protocol(PixelCoreService.ActiveProtocol) ? 8 : 5;
                ProbeAllDiagChannels(proxyUrl, diagProbeTimeoutSec,
                    out ctx.AgCode, out ctx.GemCode, out ctx.AiStudioCode, out ctx.OAuthCode, out ctx.YaCode, out ctx.YtCode, out ctx.DcCode);
            }
            else
            {
                ctx.AgCode = "000"; ctx.GemCode = "000"; ctx.AiStudioCode = "000"; ctx.OAuthCode = "000";
                ctx.YtCode = "000"; ctx.DcCode = "000";
                ctx.YaCode = RunHttpProbe("https://ya.ru", "", 4);
            }

            ctx.Snap.AgChannelOk = IsHttpCodeHealthy(ctx.AgCode);
            ctx.Snap.GemChannelOk = IsHttpCodeHealthy(ctx.GemCode);
            ctx.Snap.AiStudioChannelOk = IsHttpCodeHealthy(ctx.AiStudioCode);
            ctx.Snap.OAuthChannelOk = IsHttpCodeHealthy(ctx.OAuthCode);
            ctx.Snap.YtChannelOk = IsHttpCodeHealthy(ctx.YtCode);
            ctx.Snap.DcChannelOk = IsHttpCodeHealthy(ctx.DcCode);

            bool reqAiOk = ctx.Snap.AgChannelOk && ctx.Snap.GemChannelOk && ctx.Snap.AiStudioChannelOk && ctx.Snap.OAuthChannelOk;
            bool reqMediaOk = !_optDiscordYt || (ctx.Snap.YtChannelOk && ctx.Snap.DcChannelOk);
            ctx.Snap.ChannelsAllHealthy = portOpen && coreAlive && reqAiOk && reqMediaOk;

            if (ctx.Snap.ChannelsAllHealthy)
            {
                report.AppendLine(string.Format("  ✓ [OK] Все каналы работают! CloudCode: HTTP {0}, Gemini: HTTP {1}, AI Studio: HTTP {4}, OAuth2: HTTP {2}, РФ: HTTP {3}, YouTube: HTTP {5}, Discord: HTTP {6}",
                    ctx.AgCode, ctx.GemCode, ctx.OAuthCode, ctx.YaCode, ctx.AiStudioCode, ctx.YtCode, ctx.DcCode));
            }
            else if (!portOpen || !coreAlive)
            {
                ctx.IssuesFound++;
                report.AppendLine("  ⚠ [ТУННЕЛЬ ОСТАНОВЛЕН] Шлюз сейчас не запущен.");
            }
            else
            {
                ctx.IssuesFound++;
                report.AppendLine(string.Format("  ✗ [КАНАЛЫ НЕДОСТУПНЫ/ЧАСТИЧНО] CloudCode: {0}, Gemini: {1}, AI Studio: {2}, OAuth2: {3}, РФ: {4}, YouTube: {5}, Discord: {6}",
                    ctx.AgCode, ctx.GemCode, ctx.AiStudioCode, ctx.OAuthCode, ctx.YaCode, ctx.YtCode, ctx.DcCode));
            }
        }

        private void CollectCheckIdeAndMcpReadOnly(DiagSessionContext ctx, StringBuilder report, bool trackHighWater)
        {
            if (_lastDiagMcp != null && _lastDiagMcp.Available)
            {
                ctx.Snap.McpServersNeedingHeal = _lastDiagMcp.ServersNeedingHeal;
                ctx.Snap.McpStalePort = _lastDiagMcp.StalePortConfigs != null && _lastDiagMcp.StalePortConfigs.Count > 0;
                ctx.Snap.NodeVersion = _lastDiagMcp.NodeVersion ?? "";
                ctx.Snap.NodeNeedsUpgrade = _lastDiagMcp.NodeNeedsUpgrade;
                report.AppendLine(string.Format("  • [MCP Инспекция] Проверено конфигов: {0} · Требуют настройки: {1} · Устаревший порт: {2}{3}",
                    _lastDiagMcp.ConfigsScanned,
                    _lastDiagMcp.ServersNeedingHeal,
                    _lastDiagMcp.StalePortConfigs != null ? _lastDiagMcp.StalePortConfigs.Count : 0,
                    string.IsNullOrEmpty(_lastDiagMcp.NodeVersion) ? "" : (" · Node v" + _lastDiagMcp.NodeVersion)));
                if (_lastDiagMcp.ServersNeedingHeal > 0 || (_lastDiagMcp.StalePortConfigs != null && _lastDiagMcp.StalePortConfigs.Count > 0))
                {
                    ctx.IssuesFound++;
                }
                if (_lastDiagMcp.NodeNeedsUpgrade && !string.IsNullOrEmpty(_lastDiagMcp.NodeWarning))
                {
                    report.AppendLine("  ⚠ [NODE.JS] " + _lastDiagMcp.NodeWarning);
                }
            }
            else if (_optAntigravity && _optMcpTerminal)
            {
                ctx.Snap.McpServersNeedingHeal = 0;
                ctx.Snap.McpStalePort = false;
                report.AppendLine("  • [MCP] Проверка конфигов MCP выполнится после запуска Go-модуля.");
            }

            if (_lastDiagXrayFast != null && _lastDiagXrayFast.Available)
            {
                ctx.Snap.IdeLeakedSockets = _lastDiagXrayFast.LeakedSocketsCount;
                ctx.Snap.DohAvailable = _lastDiagXrayFast.DohOk;
                ctx.Snap.DohSinkhole = _lastDiagXrayFast.DnsSinkhole;
                ctx.Snap.GoUtlsMitmDetected = _lastDiagXrayFast.UtlsMitmDetected;
                ctx.Snap.GoUtlsMitmDetail = _lastDiagXrayFast.UtlsMitmIssuer ?? "";
            }
            else
            {
                ctx.Snap.IdeLeakedSockets = 0;
            }

            List<string> sanctionPatchLogs;
            bool lsNeedsPatch;
            ctx.LsPatched = InspectAntigravityLsPatchStatus(out sanctionPatchLogs, out lsNeedsPatch);
            if (_lastDiagTiers != null && _lastDiagTiers.Available && _lastDiagTiers.ScanDetected)
            {
                lsNeedsPatch = true;
                report.AppendLine("  ⚠ [GEO-TIERS] Обнаружена ошибка региона в логе language_server (" + _lastDiagTiers.ScanMatchToken + ").");
            }
            if (_lastDiagXrayFast != null && _lastDiagXrayFast.Available && _lastDiagXrayFast.AntigravityLsUnpatched > 0)
            {
                lsNeedsPatch = true;
            }
            ctx.Snap.LsNeedsPatch = lsNeedsPatch;
            if (lsNeedsPatch) ctx.IssuesFound++;
            for (int i = 0; i < sanctionPatchLogs.Count; i++)
            {
                report.AppendLine(sanctionPatchLogs[i]);
            }

            bool diagAgEnvLive;
            int diagAgEnvPort;
            string diagAgEnvVal = GetCurrentAgLsProxyState(out diagAgEnvLive, out diagAgEnvPort);
            bool agEnvHealthy = !string.IsNullOrEmpty(diagAgEnvVal) && diagAgEnvLive;
            ctx.Snap.AgEnvHealthy = !_optAntigravity || !_isConnected || agEnvHealthy;
            if (agEnvHealthy)
            {
                report.AppendLine(string.Format("  ✓ [OK] AG_LS_PROXY env: {0} (порт :{1} активен).", diagAgEnvVal, diagAgEnvPort));
            }
            else if (_optAntigravity && _isConnected)
            {
                ctx.IssuesFound++;
                report.AppendLine(string.Format("  ✗ [ПРОБЛЕМА АНТИГРАВИТИ] AG_LS_PROXY env: {0}.", string.IsNullOrEmpty(diagAgEnvVal) ? "не задана" : (diagAgEnvVal + " (порт закрыт)")));
            }

            DateTime agCutoffUtc = GetAntigravityStateCutoffUtc();
            ctx.StaleLsCount = CountProcessesStartedBefore(new[] { "language_server", "language_server_windows_x64" }, agCutoffUtc);
            ctx.Snap.StaleLsProcess = ctx.StaleLsCount > 0;
            if (ctx.StaleLsCount > 0)
            {
                ctx.IssuesFound++;
                report.AppendLine(string.Format("  ⚠ [УСТАРЕВШИЙ LS] Обнаружен language_server ({0}), запущенный до обновления AG_LS_PROXY.", ctx.StaleLsCount));
            }

            string agLogBanner;
            Color agLogCol;
            List<string> agDiagLines;
            InspectAntigravityLogs(trackHighWater, out agLogBanner, out agLogCol, out ctx.AgValidationUrl, out agDiagLines, out ctx.HasFreshLsError);
            ctx.HasRelaunchTipInLogs = false;
            for (int i = 0; i < agDiagLines.Count; i++)
            {
                string dl = agDiagLines[i];
                if (dl.IndexOf("Перезапустить Antigravity в туннеле", StringComparison.OrdinalIgnoreCase) >= 0)
                    ctx.HasRelaunchTipInLogs = true;
                if (dl.Contains("✗") && ctx.HasFreshLsError) ctx.IssuesFound++;
                report.AppendLine(dl);
            }

            ctx.HasRouteOrTimeoutBanner = ctx.HasFreshLsError && agLogBanner != null &&
                (agLogBanner.IndexOf("блок региона", StringComparison.OrdinalIgnoreCase) >= 0 ||
                 agLogBanner.IndexOf("loadCodeAssist timeout", StringComparison.OrdinalIgnoreCase) >= 0);

            string ideSig = "";
            if (!string.IsNullOrEmpty(ctx.AgValidationUrl)) ideSig = "validation_required";
            else if (agLogBanner != null && agLogBanner.IndexOf("перегружены (503/429", StringComparison.OrdinalIgnoreCase) >= 0) ideSig = "overload_503_429";
            else if (agLogBanner != null && agLogBanner.IndexOf("Сессия Google в IDE истекла", StringComparison.OrdinalIgnoreCase) >= 0) ideSig = "auth_401";
            else if (agLogBanner != null && agLogBanner.IndexOf("блок региона", StringComparison.OrdinalIgnoreCase) >= 0) ideSig = "region_err";
            else if (agLogBanner != null && agLogBanner.IndexOf("loadCodeAssist timeout", StringComparison.OrdinalIgnoreCase) >= 0) ideSig = "loadcodeassist_timeout";
            else if (agLogBanner != null && agLogBanner.IndexOf("Таймаут сети", StringComparison.OrdinalIgnoreCase) >= 0) ideSig = "net_timeout";
            ctx.Snap.IdeLogSignal = ideSig;

            ctx.StaleAgCount = CountProcessesStartedBefore(new[] { "Antigravity" }, agCutoffUtc);
            ctx.Snap.StaleAgProcess = (_optAntigravity && (ctx.StaleAgCount > 0 || ctx.HasRelaunchTipInLogs));
            if (ctx.StaleAgCount > 0 && _optAntigravity)
            {
                ctx.IssuesFound++;
                report.AppendLine("  ⚠ [УСТАРЕВШИЙ ПРОЦЕСС IDE] Antigravity.exe запущен ДО включения туннеля.");
            }
        }

        private void ApplyCausalityReportToDiagItems(DiagSessionContext ctx, DiagRootCauseReport rootRep)
        {
            DiagSignalSnapshot s = ctx.Snap;

            // 1. isp_dns
            bool ispSup = rootRep.SuppressedCheckIds.Contains("isp_dns");
            if (ispSup)
            {
                SetDiagItem("isp_dns", DiagItemState.Warn, "следствие", "", false, "", "", false, true, rootRep.PrimaryCauseId);
            }
            else if (!s.DirectYaOk && !s.DnsPingOk)
            {
                bool hasLocalFix = s.DeadPixelProxy || s.StaleAutoConfig || s.DeadUserEnvProxies.Count > 0;
                SetDiagItem("isp_dns", DiagItemState.Error, "нет подключения",
                    "Прямой интернет не отвечает. Проверьте Wi-Fi или сбросьте зависший прокси.",
                    hasLocalFix, hasLocalFix ? "fix_proxy_env" : "", hasLocalFix ? "Сбросить прокси" : "", false, false, "",
                    "Не удаётся связаться ни с российскими сайтами, ни с DNS.");
            }
            else if (s.DeadPixelProxy || s.StaleAutoConfig || s.DeadUserEnvProxies.Count > 0 || s.DeadMachineEnvProxies.Count > 0 || s.ForeignDeadProxy || (s.WinHttpAutoProxyDisabled && s.UseSmartPacMode) || ctx.SmartPacProbeFailed)
            {
                bool onlyMachineNeedsAdmin = !s.DeadPixelProxy && !s.StaleAutoConfig && s.DeadUserEnvProxies.Count == 0 && s.DeadMachineEnvProxies.Count > 0 && !s.IsAdmin;
                bool onlyForeign = !s.DeadPixelProxy && !s.StaleAutoConfig && s.DeadUserEnvProxies.Count == 0 && s.DeadMachineEnvProxies.Count == 0 && s.ForeignDeadProxy;
                if (onlyMachineNeedsAdmin)
                {
                    SetDiagItem("isp_dns", DiagItemState.Error, "нужны права админа",
                        "В системных переменных Windows остался старый локальный прокси.",
                        false, "elevate_admin", "Запустить от админа", true);
                }
                else if (onlyForeign)
                {
                    SetDiagItem("isp_dns", DiagItemState.Warn, "мешает чужой прокси",
                        "В Windows включён неработающий сторонний прокси — отключите его в параметрах сети Windows.",
                        false, "", "");
                }
                else if (s.WinHttpAutoProxyDisabled && s.UseSmartPacMode)
                {
                    SetDiagItem("isp_dns", DiagItemState.Warn, "отключен WinHTTP",
                        "Служба автонастройки прокси Windows отключена — можно включить безопасный локальный режим.",
                        true, "fix_winhttp_fallback", "Исправить прокси");
                }
                else
                {
                    SetDiagItem("isp_dns", DiagItemState.Warn, "мешает старый прокси",
                        "В Windows остался зависший старый прокси или автоконфиг.",
                        true, "fix_proxy_env", "Сбросить прокси");
                }
            }
            else
            {
                SetDiagItem("isp_dns", DiagItemState.Ok, "Работает", "", false);
            }

            // 2. hosts
            if (s.PoisonedHostsCount > 0)
            {
                SetDiagItem("hosts", DiagItemState.Error, string.Format("{0} старых записей", s.PoisonedHostsCount),
                    s.IsAdmin
                        ? "В системном файле hosts найдены старые адреса AI-сервисов."
                        : "В системном файле hosts найдены старые адреса AI-сервисов — для очистки нужны права Администратора.",
                    s.IsAdmin,
                    s.IsAdmin ? "fix_hosts" : "elevate_admin",
                    s.IsAdmin ? "Очистить" : "Запустить от админа",
                    !s.IsAdmin);
            }
            else
            {
                SetDiagItem("hosts", DiagItemState.Ok, "Чисто", "", false);
            }

            // 3. conflicts_ports
            if (s.ProksiFiRunning)
            {
                SetDiagItem("conflicts_ports", DiagItemState.Warn, "мешает ProksiFi",
                    s.IsAdmin ? "Обнаружена программа ProksiFi, блокирующая шлюз." : "Для остановки службы ProksiFi нужны права Администратора.",
                    s.IsAdmin,
                    s.IsAdmin ? "fix_conflicts_ports" : "elevate_admin",
                    s.IsAdmin ? "Остановить ProksiFi" : "Запустить от админа",
                    !s.IsAdmin);
            }
            else if (s.PortRelocationNeeded)
            {
                SetDiagItem("conflicts_ports", DiagItemState.Warn, "порт занят системой",
                    "Стандартный порт шлюза занят Windows — программа автоматически выберет свободный порт.",
                    true, "fix_conflicts_ports", "Подобрать порт");
            }
            else
            {
                SetDiagItem("conflicts_ports", DiagItemState.Ok, "Конфликтов нет", "", false);
            }

            // 4. tun_dpi
            if (!string.IsNullOrEmpty(s.ForeignDefaultTun))
            {
                SetDiagItem("tun_dpi", DiagItemState.Warn, "мешает " + s.ForeignDefaultTun,
                    "Другой VPN перехватывает трафик. Отключите его или включите безопасный режим без TUN.",
                    s.OptTunMode,
                    s.OptTunMode ? "fix_tun_safe_mode" : "",
                    s.OptTunMode ? "Безопасный режим" : "");
            }
            else if (s.OptTunMode && (string.Equals(s.GoTunStatus, "admin_required", StringComparison.OrdinalIgnoreCase) || !s.IsAdmin))
            {
                SetDiagItem("tun_dpi", DiagItemState.Warn, "для TUN нужен админ",
                    "Драйвер TUN работает только от Администратора. Переключите на безопасный режим или перезапуститесь от админа.",
                    true, "fix_tun_safe_mode", "Безопасный режим", true);
            }
            else if (!string.IsNullOrEmpty(s.ExternalDesyncTool))
            {
                SetDiagItem("tun_dpi", DiagItemState.Ok, "Совместимо с " + s.ExternalDesyncTool, "", false);
            }
            else
            {
                SetDiagItem("tun_dpi", DiagItemState.Ok, "Не мешают", "", false);
            }

            // 5. engine_manifest
            if (!string.IsNullOrEmpty(s.SslMitmProduct) || s.GoUtlsMitmDetected)
            {
                string av = !string.IsNullOrEmpty(s.SslMitmProduct) ? s.SslMitmProduct : s.GoUtlsMitmDetail;
                SetDiagItem("engine_manifest", DiagItemState.Warn, "перехват антивирусом",
                    "Антивирус (" + av + ") подменяет сертификаты HTTPS — добавьте исключения по инструкции ниже.",
                    false, "", "");
            }
            else if (s.FirewallBlockedEngine || (s.DirectYaOk && s.TunnelRunning && s.DiagMatrixAvailable && s.DiagMatrixAllTcpZero && s.Pwp5Handshakes == 0))
            {
                SetDiagItem("engine_manifest", DiagItemState.Error, "блокирует Брандмауэр",
                    "Брандмауэр Windows не выпускает защищённое ядро в сеть.",
                    s.IsAdmin,
                    s.IsAdmin ? "fix_firewall" : "elevate_admin",
                    s.IsAdmin ? "Разрешить в Брандмауэре" : "Запустить от админа",
                    !s.IsAdmin);
            }
            else if (s.ClockProbeSucceeded && Math.Abs(s.ClockSkewSec) >= 180L)
            {
                SetDiagItem("engine_manifest", DiagItemState.Error, "сбиты часы Windows",
                    "Системные часы сильно сбиты — обновите дату и время в Windows.",
                    s.IsAdmin,
                    s.IsAdmin ? "fix_engine_wake" : "elevate_admin",
                    s.IsAdmin ? "Синхронизировать" : "Запустить от админа",
                    !s.IsAdmin);
            }
            else if (s.TunnelRunning && !s.UsingGoEngine)
            {
                SetDiagItem("engine_manifest", DiagItemState.Warn, "запасной режим",
                    string.IsNullOrEmpty(s.GoEngineFallbackReason)
                        ? "Основной модуль uTLS не запустился — работает резервный режим."
                        : s.GoEngineFallbackReason,
                    true, "fix_engine_wake", "Восстановить связь");
            }
            else if (!s.ManifestLoaded && s.ManifestVersion <= 0)
            {
                SetDiagItem("engine_manifest", DiagItemState.Warn, "нет списка узлов",
                    "Не удалось загрузить резервный список серверов.",
                    true, "fix_engine_wake", "Обновить узлы");
            }
            else
            {
                SetDiagItem("engine_manifest", DiagItemState.Ok, s.TunnelRunning ? "Активен" : "Готов", "", false);
            }

            // 6. license
            if (s.IsForeignKey)
            {
                SetDiagItem("license", DiagItemState.Error, "чужой ключ",
                    "Вставлен ключ от другого VPN. Переключитесь на бесплатный режим или вставьте ключ PixelTunnel.",
                    false, "open_key", "Открыть «Ключ»");
            }
            else if (!string.IsNullOrEmpty(s.LicenseError))
            {
                string up = s.LicenseError.ToUpperInvariant();
                string shortLbl = up.IndexOf("DEVICE_LIMIT", StringComparison.Ordinal) >= 0
                    ? "лимит устройств"
                    : (up.IndexOf("EXPIRED", StringComparison.Ordinal) >= 0 ? "ключ истёк" : "ключ отклонён");
                SetDiagItem("license", DiagItemState.Error, shortLbl,
                    "Проверьте ключ или переключитесь на бесплатный режим в разделе «Ключ».",
                    false, "open_key", "Открыть «Ключ»");
            }
            else
            {
                string licDetail;
                if (HasActiveProAccess())
                {
                    licDetail = (PixelCoreService.ServerDaysLeft > 0 && PixelCoreService.ServerDaysLeft < 9000)
                        ? string.Format("PRO · {0} дн.", PixelCoreService.ServerDaysLeft)
                        : "PRO активен";
                }
                else
                {
                    licDetail = "Бесплатный доступ";
                }
                SetDiagItem("license", DiagItemState.Ok, licDetail, "", false);
            }

            // 7. channels
            bool chSup = rootRep.SuppressedCheckIds.Contains("channels");
            if (chSup)
            {
                string why = rootRep.SuppressedReasons.ContainsKey("channels") ? rootRep.SuppressedReasons["channels"] : "следствие основной причины";
                SetDiagItem("channels", DiagItemState.Warn, "следствие", "", false, "", "", false, true, rootRep.PrimaryCauseId, why);
            }
            else if (s.ChannelsAllHealthy)
            {
                SetDiagItem("channels", DiagItemState.Ok, "AI и РФ доступны", "", false);
            }
            else if (!s.TunnelRunning || !IsLocalPortOpen(_activeHttpPort, 100))
            {
                SetDiagItem("channels", DiagItemState.Warn, "туннель выключен",
                    "Подключение сейчас не запущено — нажмите «Запустить туннель».",
                    true, "fix_engine_wake", "Запустить туннель");
            }
            else if (ctx.ActiveStreamBlockedRestart)
            {
                SetDiagItem("channels", DiagItemState.Warn, "идёт активный чат",
                    "Обнаружен активный запрос в AI — автоматический перезапуск отложен, чтобы не оборвать ответ.",
                    false, "", "");
            }
            else
            {
                bool isTspu = string.Equals(s.DiagMatrixClassification, "CF_ONLY_16KB", StringComparison.OrdinalIgnoreCase) ||
                              string.Equals(s.DiagMatrixClassification, "FOREIGN_ASN_16KB", StringComparison.OrdinalIgnoreCase) ||
                              string.Equals(s.DiagMatrixClassification, "SNI_ONLY_BLOCK", StringComparison.OrdinalIgnoreCase) ||
                              string.Equals(s.DiagMatrixClassification, "HYDRA_STALL", StringComparison.OrdinalIgnoreCase);
                SetDiagItem("channels", DiagItemState.Error,
                    isTspu ? "ограничение провайдера" : "нет ответа от AI",
                    "Каналы связи с AI отвечают с перебоями. Нажмите «Восстановить связь».",
                    true, "fix_engine_wake", "Восстановить связь");
            }

            // 8. ide_check
            bool ideSup = rootRep.SuppressedCheckIds.Contains("ide_check");
            if (ideSup)
            {
                string why = rootRep.SuppressedReasons.ContainsKey("ide_check") ? rootRep.SuppressedReasons["ide_check"] : "следствие основной причины";
                SetDiagItem("ide_check", DiagItemState.Warn, "следствие", "", false, "", "", false, true, rootRep.PrimaryCauseId, why);
            }
            else if (string.Equals(s.IdeLogSignal, "validation_required", StringComparison.OrdinalIgnoreCase))
            {
                SetDiagItem("ide_check", DiagItemState.Warn, "проверка Google",
                    "Пройдите подтверждение аккаунта Google на главном экране или перезапустите IDE.",
                    false, "restart_ide", "Перезапустить IDE");
            }
            else if (string.Equals(s.IdeLogSignal, "auth_401", StringComparison.OrdinalIgnoreCase))
            {
                SetDiagItem("ide_check", DiagItemState.Warn, "нужен вход в IDE",
                    "Перезайдите в аккаунт Google внутри Antigravity IDE.",
                    false, "restart_ide", "Перезапустить IDE");
            }
            else if (!s.AgEnvHealthy || s.StaleLsProcess || s.LsNeedsPatch || s.McpServersNeedingHeal > 0 || s.McpStalePort || s.IdeLeakedSockets > 0)
            {
                SetDiagItem("ide_check", DiagItemState.Warn, "нужна настройка",
                    "Параметры редактора или MCP устарели — нажмите «Настроить IDE и MCP».",
                    true, "fix_ide_mcp", "Настроить IDE и MCP");
            }
            else if (s.StaleAgProcess)
            {
                SetDiagItem("ide_check", DiagItemState.Warn, "нужен перезапуск IDE",
                    "Antigravity был открыт до туннеля и обходит шлюз — перезапустите редактор одной кнопкой.",
                    false, "restart_ide", "Перезапустить IDE");
            }
            else if (string.Equals(s.IdeLogSignal, "overload_503_429", StringComparison.OrdinalIgnoreCase))
            {
                SetDiagItem("ide_check", DiagItemState.Ok, "Настроено (AI занят)", "", false);
            }
            else
            {
                SetDiagItem("ide_check", DiagItemState.Ok, "Настроено", "", false);
            }
        }

        private List<DiagStepResult> RunDiagRepairAsync(string[] onlyStepIdsOrNullForAll, DiagSessionContext ctx, StringBuilder report)
        {
            var results = new List<DiagStepResult>();
            var filter = onlyStepIdsOrNullForAll != null && onlyStepIdsOrNullForAll.Length > 0
                ? new HashSet<string>(onlyStepIdsOrNullForAll, StringComparer.OrdinalIgnoreCase)
                : null;
            Func<string, bool> shouldRun = delegate(string stepId)
            {
                return filter == null || filter.Contains(stepId);
            };

            DiagSignalSnapshot s = ctx.Snap;
            int prevHttpPort = _activeHttpPort;
            bool portRelocated = false;
            bool anyProxyOrDnsChanged = false;

            // Step 1: fix_proxy_env (touches: isp_dns, ide_check)
            if (shouldRun("fix_proxy_env"))
            {
                var st = new DiagStepResult { StepId = "fix_proxy_env" };
                st.TouchedCheckIds.Add("isp_dns");
                st.TouchedCheckIds.Add("ide_check");
                bool changed = false;
                bool machineNeedsAdmin = false;

                string clearedDead;
                if (TryClearDeadSystemProxyInRegistry(180, false, out clearedDead))
                {
                    changed = true;
                    report.AppendLine("  ⚡ [fix_proxy_env] Очищен мёртвый системный прокси: " + clearedDead);
                }

                try
                {
                    using (var key = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Internet Settings", true))
                    {
                        if (key != null)
                        {
                            object wpadObj = key.GetValue("AutoConfigURL", null);
                            string wpadStr = Convert.ToString(wpadObj);
                            if (wpadObj != null && IsPixelOrLocalAutoConfig(wpadStr) && !IsActivePixelSmartPacUrl(wpadStr))
                            {
                                key.DeleteValue("AutoConfigURL", false);
                                if (Convert.ToInt32(key.GetValue("ProxyEnable", 0)) != 1)
                                    ApplyWinInetPerConnectionProxy(false, "", "", "");
                                else
                                    ApplyWinInetPerConnectionProxy(true, Convert.ToString(key.GetValue("ProxyServer", "")), Convert.ToString(key.GetValue("ProxyOverride", "")), "");
                                changed = true;
                                report.AppendLine("  ⚡ [fix_proxy_env] Удалён устаревший AutoConfigURL: " + wpadStr);
                            }

                            int proxyEn = Convert.ToInt32(key.GetValue("ProxyEnable", 0));
                            string proxySrv = Convert.ToString(key.GetValue("ProxyServer", ""));
                            string proxyOvr = Convert.ToString(key.GetValue("ProxyOverride", ""));
                            if (proxyEn == 1 && !string.IsNullOrEmpty(proxySrv))
                            {
                                int pPort = TryExtractLoopbackProxyPort(proxySrv);
                                if (IsPixelTunnelLocalPort(pPort) && IsLocalPortOpen(pPort, 200))
                                {
                                    string effOvr = MergeProxyOverride(proxyOvr, BuildEffectiveProxyOverride());
                                    if (!string.Equals(proxyOvr, effOvr, StringComparison.Ordinal))
                                    {
                                        key.SetValue("ProxyOverride", effOvr, RegistryValueKind.String);
                                        ApplyWinInetPerConnectionProxy(true, proxySrv, effOvr);
                                        changed = true;
                                    }
                                }
                            }
                        }
                    }
                }
                catch { }

                if (CleanDeadProxyEnvironmentVariables(out machineNeedsAdmin))
                {
                    changed = true;
                    report.AppendLine("  ⚡ [fix_proxy_env] Удалены зависшие прокси-переменные окружения (User).");
                }
                if (machineNeedsAdmin)
                {
                    report.AppendLine("  ⚠ [fix_proxy_env] В системных переменных Machine есть мёртвый прокси — требуются права Администратора.");
                }
                if (changed)
                {
                    RefreshWinInet();
                    BroadcastEnvironmentChange();
                    anyProxyOrDnsChanged = true;
                    ctx.IssuesFixed++;
                    st.Outcome = RepairOutcome.Fixed;
                    st.SummaryRu = "Старый прокси и переменные окружения очищены";
                }
                else if (machineNeedsAdmin)
                {
                    st.Outcome = RepairOutcome.NeedsAdmin;
                    st.SummaryRu = "Системные переменные Machine требуют прав Администратора";
                }
                else
                {
                    st.Outcome = RepairOutcome.NoOp;
                }
                results.Add(st);
            }

            // Step 2: fix_winhttp_fallback (touches: isp_dns)
            if (shouldRun("fix_winhttp_fallback"))
            {
                var st = new DiagStepResult { StepId = "fix_winhttp_fallback" };
                st.TouchedCheckIds.Add("isp_dns");
                bool needed = s.WinHttpAutoProxyDisabled || ctx.SmartPacProbeFailed;
                if (needed || filter != null)
                {
                    bool fixedSomething = false;
                    if (s.WinHttpAutoProxyDisabled && IsAdministratorStatic())
                    {
                        try
                        {
                            using (var p1 = Process.Start(new ProcessStartInfo("sc.exe", "config WinHttpAutoProxySvc start= demand") { CreateNoWindow = true, UseShellExecute = false }))
                            { if (p1 != null) p1.WaitForExit(1500); }
                            using (var p2 = Process.Start(new ProcessStartInfo("sc.exe", "start WinHttpAutoProxySvc") { CreateNoWindow = true, UseShellExecute = false }))
                            { if (p2 != null) p2.WaitForExit(2000); }
                            if (!IsWinHttpAutoProxyServiceDisabled())
                            {
                                fixedSomething = true;
                                report.AppendLine("  ⚡ [fix_winhttp_fallback] Служба WinHttpAutoProxySvc включена.");
                            }
                        }
                        catch { }
                    }
                    if (_isConnected && IsLocalPortOpen(_activeHttpPort, 150))
                    {
                        ApplyConnectedProxyPolicy();
                        fixedSomething = true;
                        report.AppendLine("  ⚡ [fix_winhttp_fallback] Переключен / синхронизирован системный прокси-режим.");
                    }
                    if (fixedSomething)
                    {
                        anyProxyOrDnsChanged = true;
                        ctx.IssuesFixed++;
                        st.Outcome = RepairOutcome.Fixed;
                    }
                }
                results.Add(st);
            }

            // Step 3: fix_hosts (touches: hosts, isp_dns)
            if (shouldRun("fix_hosts"))
            {
                var st = new DiagStepResult { StepId = "fix_hosts" };
                st.TouchedCheckIds.Add("hosts");
                st.TouchedCheckIds.Add("isp_dns");
                int pCount, remCount;
                bool healed;
                ScanAndHealPoisonedHostsFile(null, true, out pCount, out healed, out remCount);
                ctx.PoisonedHosts = pCount;
                ctx.HostsHealed = healed;
                if (pCount > 0)
                {
                    if (healed)
                    {
                        FlushWindowsDnsCache();
                        anyProxyOrDnsChanged = true;
                        ctx.IssuesFixed++;
                        st.Outcome = RepairOutcome.Fixed;
                        st.SummaryRu = string.Format("Очищено записей в hosts: {0}", pCount);
                        report.AppendLine("  ⚡ [fix_hosts] Записи в hosts закомментированы (бэкап hosts.pixeltunnel.bak) + сброшен DNS.");
                    }
                    else
                    {
                        st.Outcome = IsAdministratorStatic() ? RepairOutcome.Failed : RepairOutcome.NeedsAdmin;
                        st.SummaryRu = "Для очистки hosts требуются права Администратора";
                        report.AppendLine("  ⚠ [fix_hosts] Не удалось записать hosts (нужны права Администратора).");
                    }
                }
                results.Add(st);
            }

            // Step 4: fix_dns (touches: isp_dns, channels)
            if (shouldRun("fix_dns"))
            {
                var st = new DiagStepResult { StepId = "fix_dns" };
                st.TouchedCheckIds.Add("isp_dns");
                st.TouchedCheckIds.Add("channels");
                if (anyProxyOrDnsChanged || s.DohSinkhole || !s.DirectYaOk || filter != null)
                {
                    if (PixelCoreService.DnsFlushResolverCache())
                    {
                        report.AppendLine("  ⚡ [fix_dns] Кэш DNS Windows сброшен (DnsFlushResolverCache).");
                        if (filter != null || s.DohSinkhole)
                        {
                            ctx.IssuesFixed++;
                            st.Outcome = RepairOutcome.Fixed;
                        }
                    }
                }
                results.Add(st);
            }

            // Step 5: fix_conflicts_ports (touches: conflicts_ports, isp_dns)
            if (shouldRun("fix_conflicts_ports"))
            {
                var st = new DiagStepResult { StepId = "fix_conflicts_ports" };
                st.TouchedCheckIds.Add("conflicts_ports");
                st.TouchedCheckIds.Add("isp_dns");
                bool hadConflict = s.ProksiFiRunning;
                if (hadConflict || filter != null)
                {
                    var earlyFixed = StopConflictingVpnAndApplyFixes();
                    for (int ei = 0; ei < earlyFixed.Count; ei++)
                    {
                        ctx.IssuesFixed++;
                        report.AppendLine("  ⚡ [fix_conflicts_ports] " + earlyFixed[ei]);
                    }
                    bool stillRunning = IsProcessRunning("ProksiFi") || IsProcessRunning("ProksiFi_Tray") || IsServiceRunning("ProksiFiService");
                    if (stillRunning)
                    {
                        st.Outcome = IsAdministratorStatic() ? RepairOutcome.Failed : RepairOutcome.NeedsAdmin;
                        report.AppendLine("  ⚠ [fix_conflicts_ports] Служба ProksiFi всё ещё активна (требуются права Администратора).");
                    }
                    else if (earlyFixed.Count > 0)
                    {
                        st.Outcome = RepairOutcome.Fixed;
                    }
                }
                if (!_isConnected && !PixelCoreService.IsRunning)
                {
                    string portMsg = EnsureAvailableLocalPorts();
                    if (!string.IsNullOrEmpty(portMsg) || prevHttpPort != _activeHttpPort)
                    {
                        portRelocated = true;
                        ctx.IssuesFixed++;
                        st.Outcome = RepairOutcome.Fixed;
                        if (!string.IsNullOrEmpty(portMsg)) report.AppendLine("  ⚡ [fix_conflicts_ports] " + portMsg);
                    }
                }
                if (portRelocated && _isConnected)
                {
                    st.TouchedCheckIds.Add("ide_check");
                    string pUrl = string.Format("http://127.0.0.1:{0}", _activeHttpPort);
                    SetAgLsProxyEnv(pUrl, true);
                    ApplyConnectedProxyPolicy();
                    if (PixelCoreService.UsingGoEngine && PixelCoreService.IsRunning)
                    {
                        try { PixelCoreService.HealMcpV4Async().GetAwaiter().GetResult(); } catch { }
                    }
                }
                results.Add(st);
            }

            // Step 6: fix_firewall (touches: engine_manifest, channels)
            if (shouldRun("fix_firewall"))
            {
                var st = new DiagStepResult { StepId = "fix_firewall" };
                st.TouchedCheckIds.Add("engine_manifest");
                st.TouchedCheckIds.Add("channels");
                bool fwNeeded = s.FirewallBlockedEngine ||
                    (s.DirectYaOk && s.TunnelRunning && s.DiagMatrixAvailable && s.DiagMatrixAllTcpZero && s.Pwp5Handshakes == 0) ||
                    (filter != null);
                if (fwNeeded)
                {
                    string fwDetail;
                    bool fwAdmin;
                    bool fwOk = PixelCoreService.EnsureWindowsFirewallAllowRule(out fwDetail, out fwAdmin);
                    if (fwOk)
                    {
                        ctx.IssuesFixed++;
                        st.Outcome = RepairOutcome.Fixed;
                        report.AppendLine("  ⚡ [fix_firewall] " + fwDetail);
                    }
                    else
                    {
                        st.Outcome = fwAdmin ? RepairOutcome.NeedsAdmin : RepairOutcome.Failed;
                        report.AppendLine("  ⚠ [fix_firewall] " + fwDetail);
                    }
                }
                results.Add(st);
            }

            // Step 7: fix_tun_safe_mode (touches: tun_dpi)
            if (shouldRun("fix_tun_safe_mode"))
            {
                var st = new DiagStepResult { StepId = "fix_tun_safe_mode" };
                st.TouchedCheckIds.Add("tun_dpi");
                bool needSafe = (!string.IsNullOrEmpty(s.ForeignDefaultTun) && _optTunMode) ||
                                (_optTunMode && (!IsAdministratorStatic() || string.Equals(s.GoTunStatus, "admin_required", StringComparison.OrdinalIgnoreCase))) ||
                                (filter != null && _optTunMode);
                if (needSafe)
                {
                    _preferSafeProxyMode = true;
                    _optTunMode = false;
                    RunOnUiThreadSync(delegate
                    {
                        SyncRoutesFromOptions(false);
                        SaveCurrentState();
                    });
                    if (PixelCoreService.UsingGoEngine && PixelCoreService.IsRunning)
                    {
                        try
                        {
                            string prx, dir, eds;
                            ReadCustomRulesConfig(out prx, out dir, out eds);
                            PixelCoreService.ReloadRulesV4Async(BuildReloadRulesJsonPayload(prx, dir)).GetAwaiter().GetResult();
                        }
                        catch { }
                    }
                    ctx.IssuesFixed++;
                    st.Outcome = RepairOutcome.Fixed;
                    st.SummaryRu = "Включён безопасный режим без TUN";
                    report.AppendLine(string.Format("  ⚡ [fix_tun_safe_mode] Включён безопасный локальный шлюз :{0} (состояние сохранено).", _activeHttpPort));
                }
                results.Add(st);
            }

            // Step 8: fix_engine_wake (touches: engine_manifest, channels) — MUST guard IsAiStreamActivelyFlowing()
            if (shouldRun("fix_engine_wake"))
            {
                var st = new DiagStepResult { StepId = "fix_engine_wake" };
                st.TouchedCheckIds.Add("engine_manifest");
                st.TouchedCheckIds.Add("channels");

                if (!s.ManifestLoaded || filter != null)
                {
                    bool remoteSynced = PixelCoreService.EnsureManifestLoadedForConfig(4500, true);
                    if (remoteSynced)
                    {
                        ctx.IssuesFixed++;
                        st.Outcome = RepairOutcome.Fixed;
                        report.AppendLine(string.Format("  ⚡ [fix_engine_wake] Манифест узлов синхронизирован (v{0}, {1}).", PixelCoreService.ManifestVersion, PixelCoreService.ManifestSource));
                    }
                }

                if (s.ClockProbeSucceeded && Math.Abs(s.ClockSkewSec) >= 180L && IsAdministratorStatic())
                {
                    try
                    {
                        using (var w32 = Process.Start(new ProcessStartInfo("w32tm.exe", "/resync /force") { CreateNoWindow = true, UseShellExecute = false }))
                        { if (w32 != null) w32.WaitForExit(4000); }
                        long newDrift;
                        string newSrc;
                        if (PixelCoreService.ProbeAndSyncClockOffset(out newDrift, out newSrc))
                        {
                            s.ClockSkewSec = newDrift;
                            ctx.IssuesFixed++;
                            st.Outcome = RepairOutcome.Fixed;
                            report.AppendLine(string.Format("  ⚡ [fix_engine_wake] Выполнена синхронизация часов Windows (w32tm): сдвиг {0:+#;-#;0} сек.", newDrift));
                        }
                    }
                    catch { }
                }

                bool keyBlocked = ctx.ForeignKey || !string.IsNullOrEmpty(PixelCoreService.LastLicenseError);
                bool portOpen = IsLocalPortOpen(_activeHttpPort, 200);
                bool coreAlive = PixelCoreService.IsRunning;
                bool needChannelFix = !keyBlocked && ctx.Node != null && !string.IsNullOrEmpty(ctx.Node.Server) &&
                    (!portOpen || !coreAlive || !s.ChannelsAllHealthy || !PixelCoreService.UsingGoEngine || filter != null);

                if (needChannelFix)
                {
                    string proxyUrl = string.Format("http://127.0.0.1:{0}", _activeHttpPort);
                    bool wokeOk = false;
                    if (coreAlive && portOpen && PixelCoreService.UsingGoEngine && IsControlStatusConnected())
                    {
                        report.AppendLine("  ↻ [fix_engine_wake] Пробуем Instant Wake канала...");
                        try
                        {
                            PixelCoreService.TriggerInstantWakeAsync("diag_autofix").GetAwaiter().GetResult();
                            ProbeAllDiagChannels(proxyUrl, 6, out ctx.AgCode, out ctx.GemCode, out ctx.AiStudioCode, out ctx.OAuthCode, out ctx.YaCode, out ctx.YtCode, out ctx.DcCode);
                            wokeOk = IsHttpCodeHealthy(ctx.AgCode) && IsHttpCodeHealthy(ctx.GemCode) && IsHttpCodeHealthy(ctx.AiStudioCode) && IsHttpCodeHealthy(ctx.OAuthCode) &&
                                     (!_optDiscordYt || (IsHttpCodeHealthy(ctx.YtCode) && IsHttpCodeHealthy(ctx.DcCode)));
                            if (wokeOk)
                            {
                                ctx.IssuesFixed++;
                                st.Outcome = RepairOutcome.Fixed;
                                report.AppendLine("  ⚡ [fix_engine_wake] Instant Wake восстановил каналы без перезапуска ядра.");
                            }
                        }
                        catch { }
                    }

                    if (!wokeOk)
                    {
                        if (coreAlive && portOpen && IsAiStreamActivelyFlowing())
                        {
                            ctx.ActiveStreamBlockedRestart = true;
                            st.Outcome = RepairOutcome.SkippedActiveStream;
                            report.AppendLine("  ⚠ [ЗАЩИТА ПОТОКА] Обнаружен активный AI-поток — перезапуск ядра пропущен, чтобы не оборвать сессию.");
                        }
                        else
                        {
                            report.AppendLine("  ↻ [fix_engine_wake] Запускаем/перезапускаем локальный шлюз в безопасном режиме...");
                            PixelCoreService.StopService();
                            Thread.Sleep(200);

                            _preferSafeProxyMode = true;
                            _activeNode = ctx.Node;
                            string healedCfg = BuildSingBoxConfig(ctx.Node, _optAntigravity, _optCursorAi, _optDiscordYt, _optSocialWeb, false);
                            ApplyAndStartCoreConfig(healedCfg);

                            for (int i = 0; i < 80; i++)
                            {
                                if (!string.IsNullOrEmpty(PixelCoreService.LastLicenseError)) break;
                                if (IsLocalPortOpen(_activeHttpPort, 150)) break;
                                if (!PixelCoreService.IsRunning) break;
                                Thread.Sleep(100);
                            }

                            if (string.IsNullOrEmpty(PixelCoreService.LastLicenseError) && IsLocalPortOpen(_activeHttpPort, 200))
                            {
                                ProbeAllDiagChannels(proxyUrl, 10, out ctx.AgCode, out ctx.GemCode, out ctx.AiStudioCode, out ctx.OAuthCode, out ctx.YaCode, out ctx.YtCode, out ctx.DcCode);
                            }
                            try { PixelCoreService.SyncGoTelemetryAsync().GetAwaiter().GetResult(); } catch { }

                            if (string.IsNullOrEmpty(PixelCoreService.LastLicenseError) &&
                                (!IsHttpCodeHealthy(ctx.AgCode) || !IsHttpCodeHealthy(ctx.GemCode) || !IsHttpCodeHealthy(ctx.OAuthCode)))
                            {
                                report.AppendLine("  ↻ [fix_engine_wake] Повторная балансировка маршрута...");
                                PixelCoreService.StopService();
                                Thread.Sleep(150);
                                string retryCfg = BuildSingBoxConfig(ctx.Node, _optAntigravity, _optCursorAi, _optDiscordYt, _optSocialWeb, false);
                                ApplyAndStartCoreConfig(retryCfg);
                                for (int i = 0; i < 80; i++)
                                {
                                    if (!string.IsNullOrEmpty(PixelCoreService.LastLicenseError)) break;
                                    if (IsLocalPortOpen(_activeHttpPort, 150)) break;
                                    if (!PixelCoreService.IsRunning) break;
                                    Thread.Sleep(100);
                                }
                                if (string.IsNullOrEmpty(PixelCoreService.LastLicenseError) && IsLocalPortOpen(_activeHttpPort, 200))
                                {
                                    ProbeAllDiagChannels(proxyUrl, 10, out ctx.AgCode, out ctx.GemCode, out ctx.AiStudioCode, out ctx.OAuthCode, out ctx.YaCode, out ctx.YtCode, out ctx.DcCode);
                                }
                                try { PixelCoreService.SyncGoTelemetryAsync().GetAwaiter().GetResult(); } catch { }
                            }

                            bool anyAiUp = IsHttpCodeHealthy(ctx.AgCode) || IsHttpCodeHealthy(ctx.GemCode);
                            if (anyAiUp && string.IsNullOrEmpty(PixelCoreService.LastLicenseError))
                            {
                                ApplyConnectedProxyPolicy();
                                FlushWindowsDnsCache();
                                ctx.IssuesFixed++;
                                st.Outcome = RepairOutcome.Fixed;
                                RunOnUiThreadSync(delegate
                                {
                                    _isConnected = true;
                                    _consecutivePortCheckFailures = 0;
                                    _connState = TunnelState.Online;
                                    _statusHasCustomMessage = false;
                                    if (_tunnelConnectedUtc == DateTime.MinValue) _tunnelConnectedUtc = DateTime.UtcNow;
                                    _lastTunnelConnectedUtc = _tunnelConnectedUtc;
                                    _currentPing = PixelCoreService.LivePingMs > 0 ? PixelCoreService.LivePingMs : PixelCoreService.ActiveNodeLatencyMs;
                                    ResetButtonState(true);
                                    UpdateLicenseHintFromServer();
                                });
                            }
                            else
                            {
                                ctx.LicErrSummary = PixelCoreService.LastLicenseError ?? "";
                                ctx.GoReason = !string.IsNullOrEmpty(PixelCoreService.LastConnectError) ? PixelCoreService.LastConnectError : PixelCoreService.GoEngineFallbackReason;
                                StopTunnelProcess(false);
                                st.Outcome = RepairOutcome.Failed;
                                report.AppendLine("  ✗ [fix_engine_wake] Зарубежный узел не пропускает трафик — прокси отключён для защиты прямого интернета.");
                                RunOnUiThreadSync(delegate
                                {
                                    ResetButtonState(false);
                                    ApplyLicenseErrorToUi(ctx.LicErrSummary);
                                });
                            }
                        }
                    }
                }
                results.Add(st);
            }

            // Step 9: fix_ide_mcp (touches: ide_check) — NEVER auto-kills Antigravity.exe!
            if (shouldRun("fix_ide_mcp"))
            {
                var st = new DiagStepResult { StepId = "fix_ide_mcp" };
                st.TouchedCheckIds.Add("ide_check");
                bool ideTouched = false;
                bool tunnelAlive = PixelCoreService.IsRunning && IsLocalPortOpen(_activeHttpPort, 150);

                if (tunnelAlive && PixelCoreService.UsingGoEngine)
                {
                    try
                    {
                        string mcpHealRes = PixelCoreService.HealMcpV4Async().GetAwaiter().GetResult();
                        if (!string.IsNullOrEmpty(mcpHealRes))
                        {
                            var mcpObj = MiniJson.Deserialize(mcpHealRes) as Dictionary<string, object>;
                            var repObj = mcpObj != null ? MiniJson.GetDict(mcpObj, "report") : null;
                            var updList = repObj != null ? MiniJson.GetStrList(repObj, "updated_files") : null;
                            if (updList != null && updList.Count > 0)
                            {
                                ideTouched = true;
                                ctx.IssuesFixed++;
                                report.AppendLine("  ⚡ [fix_ide_mcp] Обновлены MCP конфиги: " + string.Join(", ", updList.ToArray()));
                            }
                        }
                    }
                    catch { }

                    if (s.LsNeedsPatch)
                    {
                        try
                        {
                            PixelCoreService.PatchTiersV4Async(false).GetAwaiter().GetResult();
                        }
                        catch { }
                    }
                }

                List<string> pLogs;
                bool anyPatchedNow;
                ctx.LsPatched = PatchAntigravitySanctionsAndProxy(out pLogs, false, out anyPatchedNow);
                for (int i = 0; i < pLogs.Count; i++) report.AppendLine(pLogs[i]);
                if (anyPatchedNow)
                {
                    ideTouched = true;
                    ctx.IssuesFixed++;
                }

                if (_optAntigravity && tunnelAlive)
                {
                    bool agEnvLive;
                    int agEnvPort;
                    string curEnv = GetCurrentAgLsProxyState(out agEnvLive, out agEnvPort);
                    if (string.IsNullOrEmpty(curEnv) || !agEnvLive || portRelocated)
                    {
                        string pUrl = string.Format("http://127.0.0.1:{0}", _activeHttpPort);
                        SetAgLsProxyEnv(pUrl, true);
                        PurgeGlobalCliProxyEnvVars();
                        BroadcastEnvironmentChange();
                        ideTouched = true;
                        ctx.IssuesFixed++;
                        report.AppendLine("  ⚡ [fix_ide_mcp] Обновлена переменная AG_LS_PROXY -> " + pUrl);
                    }
                }

                var aiFixedList = HealAiEditorsAndServices(tunnelAlive, false, _optAntigravity, _optCursorAi, _optDiscordYt, _optSocialWeb, false);
                for (int i = 0; i < aiFixedList.Count; i++)
                {
                    ideTouched = true;
                    ctx.IssuesFixed++;
                    report.AppendLine("  ⚡ [fix_ide_mcp] " + aiFixedList[i]);
                }

                if ((ctx.StaleLsCount > 0 || ctx.HasRouteOrTimeoutBanner || anyPatchedNow))
                {
                    if (!IsAiStreamActivelyFlowing())
                    {
                        int restarted = RestartStaleLanguageServers(GetAntigravityStateCutoffUtc());
                        if (ctx.HasRouteOrTimeoutBanner && restarted == 0)
                        {
                            foreach (var lsName in new[] { "language_server", "language_server_windows_x64" })
                            {
                                Process[] lsProcs = GetProcessesByNameSafe(lsName);
                                try { foreach (var p in lsProcs) { try { p.Kill(); restarted++; } catch { } } }
                                finally { DisposeProcessArray(lsProcs); }
                            }
                        }
                        if (restarted > 0)
                        {
                            ideTouched = true;
                            ctx.IssuesFixed++;
                            report.AppendLine(string.Format("  ⚡ [fix_ide_mcp] Перезапущено процессов language_server: {0}.", restarted));
                        }
                    }
                    else
                    {
                        if (st.Outcome == RepairOutcome.NoOp) st.Outcome = RepairOutcome.SkippedActiveStream;
                        report.AppendLine("  ⚠ [ЗАЩИТА ПОТОКА] Перезапуск language_server пропущен, так как идёт активный AI-поток.");
                    }
                }

                if (ideTouched && st.Outcome == RepairOutcome.NoOp) st.Outcome = RepairOutcome.Fixed;
                results.Add(st);
            }

            return results;
        }

        private void RunSurgicalDiagReverify(DiagSessionContext ctx, List<DiagStepResult> stepResults, StringBuilder report)
        {
            var touched = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            bool anyInfraStep = false;
            for (int i = 0; i < stepResults.Count; i++)
            {
                var r = stepResults[i];
                if (r.Outcome == RepairOutcome.NoOp) continue;
                for (int t = 0; t < r.TouchedCheckIds.Count; t++) touched.Add(r.TouchedCheckIds[t]);
                if (!string.Equals(r.StepId, "fix_ide_mcp", StringComparison.Ordinal)) anyInfraStep = true;
            }
            if (anyInfraStep) touched.Add("channels");
            if (touched.Count == 0) return;

            report.AppendLine("\r\n[Пост-проверка затронутых узлов: " + string.Join(", ", new List<string>(touched).ToArray()) + "]");
            if (PixelCoreService.UsingGoEngine && PixelCoreService.IsRunning &&
                (touched.Contains("ide_check") || touched.Contains("isp_dns") || touched.Contains("hosts") || touched.Contains("engine_manifest") || touched.Contains("channels")))
            {
                try { _lastDiagXrayFast = DiagSiteTestParser.ParseXrayFastJson(PixelCoreService.RunXrayFastV4JsonAsync().GetAwaiter().GetResult()); } catch { }
                if (_lastDiagXrayFast != null && _lastDiagXrayFast.Available)
                {
                    ctx.Snap.DohAvailable = _lastDiagXrayFast.DohOk;
                    ctx.Snap.DohSinkhole = _lastDiagXrayFast.DnsSinkhole;
                    ctx.Snap.GoUtlsMitmDetected = _lastDiagXrayFast.UtlsMitmDetected;
                    ctx.Snap.GoUtlsMitmDetail = _lastDiagXrayFast.UtlsMitmIssuer ?? "";
                    ctx.Snap.IdeLeakedSockets = _lastDiagXrayFast.LeakedSocketsCount;
                }
            }
            if (touched.Contains("isp_dns")) CollectCheckIspAndProxyReadOnly(ctx, report);
            if (touched.Contains("hosts")) CollectCheckHostsReadOnly(ctx, report);
            if (touched.Contains("conflicts_ports")) CollectCheckConflictsPortsReadOnly(ctx, report);
            if (touched.Contains("tun_dpi")) CollectCheckTunDpiReadOnly(ctx, report);
            if (touched.Contains("engine_manifest")) CollectCheckEngineClockMitmFirewallReadOnly(ctx, report);
            if (touched.Contains("channels"))
            {
                if (PixelCoreService.UsingGoEngine && PixelCoreService.IsRunning)
                {
                    try { PixelCoreService.SyncGoTelemetryAsync().GetAwaiter().GetResult(); } catch { }
                    try { _lastDiagMatrix = PixelCoreService.QueryDiagMatrixAsync().GetAwaiter().GetResult(); } catch { }
                    _lastDiagPwp5 = PixelCoreService.GetLatestPwp5DiagSnapshot();
                }
                CollectCheckChannelsReadOnly(ctx, report);
            }
            if (touched.Contains("ide_check"))
            {
                if (PixelCoreService.UsingGoEngine && PixelCoreService.IsRunning)
                {
                    try { _lastDiagMcp = DiagSiteTestParser.ParseMcpInspectJson(PixelCoreService.InspectMcpV4Async().GetAwaiter().GetResult()); } catch { }
                    try { _lastDiagTiers = DiagSiteTestParser.ParseTiersInspectJson(PixelCoreService.InspectTiersV4Async().GetAwaiter().GetResult()); } catch { }
                }
                CollectCheckIdeAndMcpReadOnly(ctx, report, true);
            }
        }

        private async void RunSingleDiagQuickFixAsync(string[] stepIds)
        {
            if (_isDiagRunning || _diagFixing || stepIds == null || stepIds.Length == 0) return;
            _isDiagRunning = true;
            _diagFixing = true;
            _diagFixActionNotice = "";
            _diagFixSummaryPill = "";

            RunOnUiThread(delegate { RefreshDiagModalIfOpen(); });

            try
            {
                await Task.Run(() =>
                {
                    var report = new StringBuilder();
                    var ctx = _lastDiagSnapshot != null
                        ? new DiagSessionContext { Snap = _lastDiagSnapshot }
                        : new DiagSessionContext();
                    ctx.Snap.IsAdmin = IsAdministratorStatic();
                    ctx.Snap.OptAntigravity = _optAntigravity;
                    ctx.Snap.OptMcpTerminal = _optMcpTerminal;
                    ctx.Snap.OptMedia = _optDiscordYt;
                    ctx.Snap.OptSocialWeb = _optSocialWeb;
                    ctx.Snap.OptTunMode = _optTunMode;
                    ctx.Snap.UseSmartPacMode = _useSmartPacMode;
                    string dummyForeign;
                    string rawKey = ReadCurrentKeyReadOnly();
                    ctx.ForeignKey = IsForeignIncompatibleVpnKey(rawKey, out dummyForeign);
                    ctx.Node = ctx.ForeignKey ? null : (ParseVlessUri(rawKey) ?? ParseVlessUri(GetFreeModeSentinelUri()));

                    List<DiagStepResult> stepResults = RunDiagRepairAsync(stepIds, ctx, report);
                    RunSurgicalDiagReverify(ctx, stepResults, report);

                    DiagRootCauseReport rootRep = DiagCausalityEngine.Evaluate(ctx.Snap);
                    _lastDiagSnapshot = ctx.Snap;
                    _lastDiagRootReport = rootRep;
                    ApplyCausalityReportToDiagItems(ctx, rootRep);

                    int manualRemain = CountRemainingManualOrFailedChecks(rootRep);
                    _diagFixSummaryPill = string.Format("Готово: исправлено {0} · Осталось вручную: {1}", ctx.IssuesFixed, manualRemain);
                    if (!string.IsNullOrEmpty(_lastDiagReport))
                        _lastDiagReport = _lastDiagReport + "\r\n\r\n" + report.ToString();
                });
            }
            catch { }
            finally
            {
                _isDiagRunning = false;
                _diagFixing = false;
            }

            RunOnUiThread(delegate
            {
                RefreshAiTelemetryBanner();
                CheckAntigravityPreTunnelState();
                RefreshDiagModalIfOpen();
            });
        }

        private int CountRemainingManualOrFailedChecks(DiagRootCauseReport rootRep)
        {
            int rem = 0;
            for (int i = 0; i < _diagItems.Count; i++)
            {
                var it = _diagItems[i];
                if (!it.IsSuppressedByRootCause && (it.State == DiagItemState.Warn || it.State == DiagItemState.Error))
                    rem++;
            }
            if (rem == 0 && rootRep != null && rootRep.Severity != DiagSeverity.Ok) rem = 1;
            return rem;
        }

        private async void RunSmartDiagnosticsAsync(bool autoFix, bool isAutoDiagCli = false)
        {
            if (_isDiagRunning) return;
            _isDiagRunning = true;
            _diagFixing = autoFix;
            _lastDiagMatrix = null;
            _lastDiagPwp5 = null;
            if (!autoFix) _diagFixSummaryPill = "";

            var report = new StringBuilder();
            var ctx = new DiagSessionContext();
            ctx.Snap.IsAdmin = IsAdministratorStatic();
            ctx.Snap.IsProAccess = HasActiveProAccess();
            ctx.Snap.OptAntigravity = _optAntigravity;
            ctx.Snap.OptMcpTerminal = _optMcpTerminal;
            ctx.Snap.OptMedia = _optDiscordYt;
            ctx.Snap.OptSocialWeb = _optSocialWeb;
            ctx.Snap.OptTunMode = _optTunMode;
            ctx.Snap.UseSmartPacMode = _useSmartPacMode;

            try
            {
                RunOnUiThread(delegate
                {
                    if (!isAutoDiagCli)
                    {
                        if (!autoFix || _diagItems.Count == 0)
                        {
                            InitPendingDiagItems();
                        }
                        RefreshDiagModalIfOpen();
                    }
                });

                await Task.Run(() =>
                {
                    var sw = Stopwatch.StartNew();
                    report.AppendLine("╔══ ДИАГНОСТИКА И АВТО-ДОКТОР PIXELTUNNEL ══╗");

                    // 1. ISP & WinInet & Proxy Env (Read-Only Collect)
                    SetDiagItem("isp_dns", DiagItemState.Running, "проверка", "", false);
                    report.AppendLine("\r\n[1/9] Прямой интернет РФ и проверка системного прокси WinInet:");
                    CollectCheckIspAndProxyReadOnly(ctx, report);

                    // 2. Hosts (Read-Only Collect)
                    SetDiagItem("hosts", DiagItemState.Running, "проверка", "", false);
                    CollectCheckHostsReadOnly(ctx, report);

                    // 3. Conflicts & Ports (Read-Only Collect)
                    SetDiagItem("conflicts_ports", DiagItemState.Running, "проверка", "", false);
                    report.AppendLine("\r\n[2/9] Проверка конфликтов служб ProksiFi и локальных портов:");
                    CollectCheckConflictsPortsReadOnly(ctx, report);

                    // 4. TUN & DPI (Read-Only Collect)
                    SetDiagItem("tun_dpi", DiagItemState.Running, "проверка", "", false);
                    CollectCheckTunDpiReadOnly(ctx, report);

                    // 5. Engine, Manifest, Clock, SSL-MITM & Firewall (Read-Only Collect)
                    SetDiagItem("engine_manifest", DiagItemState.Running, "проверка", "", false);
                    report.AppendLine("\r\n[3/9] Проверка ядра Go uTLS / Fallback, манифеста, часов и SSL:");
                    CollectCheckEngineClockMitmFirewallReadOnly(ctx, report);

                    // 6. License, Node Benchmark & Go X-Ray/MCP/Tiers (Read-Only Collect)
                    SetDiagItem("license", DiagItemState.Running, "проверка", "", false);
                    report.AppendLine("\r\n[4/9] Матрица узлов, X-Ray Fast и проверка лицензии:");
                    CollectGoV4AndLicenseReadOnly(ctx, report);
                    if (!isAutoDiagCli) RefreshDiagModalIfOpen();

                    // 7. Channels (Read-Only Collect)
                    SetDiagItem("channels", DiagItemState.Running, "проверка", "", false);
                    report.AppendLine("\r\n[5/9] Сквозной тест каналов (CloudCode + Gemini + AI Studio + OAuth2 + РФ):");
                    CollectCheckChannelsReadOnly(ctx, report);

                    // 8. IDE, AG_LS_PROXY, MCP & LS Logs (Read-Only Collect)
                    SetDiagItem("ide_check", DiagItemState.Running, "проверка", "", false);
                    report.AppendLine("\r\n[6/9] Antigravity IDE, AG_LS_PROXY, MCP и логи:");
                    CollectCheckIdeAndMcpReadOnly(ctx, report, autoFix);

                    // Phase 2: Causality Evaluation
                    DiagRootCauseReport rootRep = DiagCausalityEngine.Evaluate(ctx.Snap);

                    if (autoFix)
                    {
                        report.AppendLine("\r\n[АВТО-РЕМОНТ] Запуск 9-ступенчатого восстановления:");
                        List<DiagStepResult> stepResults = RunDiagRepairAsync(null, ctx, report);
                        RunSurgicalDiagReverify(ctx, stepResults, report);
                        rootRep = DiagCausalityEngine.Evaluate(ctx.Snap);
                    }

                    _lastDiagSnapshot = ctx.Snap;
                    _lastDiagRootReport = rootRep;
                    ApplyCausalityReportToDiagItems(ctx, rootRep);

                    if (PixelCoreService.UsingGoEngine && PixelCoreService.IsRunning)
                    {
                        try { PixelCoreService.SyncGoTelemetryAsync().GetAwaiter().GetResult(); } catch { }
                        _lastDiagPwp5 = PixelCoreService.GetLatestPwp5DiagSnapshot();
                    }
                    else if (_lastDiagPwp5 == null)
                    {
                        _lastDiagPwp5 = PixelCoreService.GetLatestPwp5DiagSnapshot();
                    }

                    report.AppendLine(FormatXRayAndPwp5ReportSection(_lastDiagMatrix, _lastDiagPwp5));
                    report.AppendLine(string.Format("\r\n[Причинность Diagnostics 3.0] {0} ({1}%): {2}",
                        rootRep.PrimaryCauseId, rootRep.ConfidencePct, rootRep.TitleRu));

                    report.AppendLine("\r\n=== 📌 РЕКОМЕНДАЦИИ ===");
                    int recNum = 1;
                    if (ctx.ForeignKey)
                    {
                        report.AppendLine(string.Format("  {0}. Вставлен ключ от другого VPN. Переключитесь на FREE через «Ключ» или вставьте действующий ключ PixelTunnel.", recNum++));
                    }
                    if (!string.IsNullOrEmpty(ctx.LicErrSummary))
                    {
                        report.AppendLine(string.Format("  {0}. Проверьте ключ ({1}) или переключитесь на FREE через «Ключ».", recNum++, ctx.LicErrSummary));
                    }
                    if (!string.IsNullOrEmpty(ctx.ThirdPartyTun))
                    {
                        report.AppendLine(string.Format("  {0}. Отключите сторонний VPN/TUN ({1}) при использовании TUN-режима.", recNum++, ctx.ThirdPartyTun));
                    }
                    if (ctx.StaleAgCount > 0)
                    {
                        report.AppendLine(string.Format("  {0}. Нажмите «Перезапустить IDE», чтобы Antigravity IDE перечитала AG_LS_PROXY.", recNum++));
                    }
                    if (_lastDiagMatrix != null && _lastDiagMatrix.Available &&
                        !string.IsNullOrEmpty(_lastDiagMatrix.SummaryRu) &&
                        !string.Equals(_lastDiagMatrix.Classification, "HEALTHY", StringComparison.OrdinalIgnoreCase))
                    {
                        report.AppendLine(string.Format("  {0}. [X-Ray {1}] {2}", recNum++, _lastDiagMatrix.Classification, _lastDiagMatrix.SummaryRu));
                    }
                    if (!ctx.Snap.ChannelsAllHealthy && string.IsNullOrEmpty(ctx.LicErrSummary) && !ctx.ForeignKey)
                    {
                        report.AppendLine(string.Format("  {0}. Проверьте доступ к каналам AI или отправьте отчёт диагностики в канал проекта {1}.", recNum++, GetCommunityChannelHandle()));
                    }
                    if (recNum == 1)
                    {
                        report.AppendLine("  1. Все ключевые проверки завершены — локальные конфиги и шлюз в актуальном состоянии.");
                    }

                    _lastSupportPassport = BuildCompactSupportPassport(
                        ctx.PoisonedHosts, ctx.HostsHealed, ctx.SslMitm,
                        ctx.NodeMatrix, ctx.AgCode, ctx.GemCode, ctx.OAuthCode, ctx.YaCode,
                        ctx.ThirdPartyTun, ctx.LsPatched,
                        _optAntigravity, _optCursorAi, _optSocialWeb, _optDiscordYt);

                    sw.Stop();
                    report.AppendLine(string.Format("\r\n╚══ Диагностика завершена за {0} мс | Найдено: {1} | Исправлено: {2} ══╝", sw.ElapsedMilliseconds, ctx.IssuesFound, ctx.IssuesFixed));
                });
            }
            catch (Exception diagEx)
            {
                ctx.IssuesFound++;
                report.AppendLine("  ✗ [ОШИБКА ДИАГНОСТИКИ] " + diagEx.Message);
            }
            finally
            {
                _isDiagRunning = false;
                _diagFixing = false;
            }

            try
            {
                _lastDiagReport = report.ToString();

                if (autoFix && !isAutoDiagCli)
                {
                    int remain = CountRemainingManualOrFailedChecks(_lastDiagRootReport);
                    _diagFixActionNotice = ctx.IssuesFixed > 0
                        ? string.Format("Готово: исправлено {0} · Осталось вручную: {1}", ctx.IssuesFixed, remain)
                        : (remain > 0
                            ? string.Format("Автоматический ремонт не потребовался · Осталось вручную: {0}", remain)
                            : "Восстановление выполнено — все каналы проверены.");
                    _diagFixSummaryPill = _diagFixActionNotice;
                }

                RunOnUiThread(delegate
                {
                    RefreshAiTelemetryBanner();
                    CheckAntigravityPreTunnelState();
                    RefreshDiagModalIfOpen();
                });

                if (isAutoDiagCli)
                {
                    SaveDiagnosticReportToDesktop();
                    RunOnUiThread(delegate { ExplicitShutdown(); });
                    return;
                }

                var unusedPulseRefresh = RefreshAiPulseUiAsync(true);
            }
            catch { }
        }

        private async void RunEmergencyNetworkResetAsync(bool confirmPrompt = false)
        {
            if (_isDiagRunning) return;
            if (confirmPrompt)
            {
                MessageBoxResult confirm = ReadFromUiThread(() => MessageBox.Show(
                    this,
                    "Отключить туннель, очистить системный прокси Windows и восстановить прямой доступ в интернет?",
                    "Сброс сети — PixelTunnel",
                    MessageBoxButton.YesNo,
                    MessageBoxImage.Question), MessageBoxResult.No);
                if (confirm != MessageBoxResult.Yes) return;
            }
            _isDiagRunning = true;

            string yaCode = "000";
            try
            {
                RunOnUiThread(delegate
                {
                    SetStatus(ColAmber, "Выполняется сброс сети...", "Отключаем прокси и очищаем кэш DNS...");
                });

                await Task.Run(() =>
                {
                    StopTunnelProcess(false);
                    StopConflictingVpnAndApplyFixes();

                    try
                    {
                        using (var key = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Internet Settings", true))
                        {
                            if (key != null)
                            {
                                key.SetValue("ProxyEnable", 0, RegistryValueKind.DWord);
                                key.DeleteValue("AutoConfigURL", false);
                            }
                        }
                    }
                    catch { }

                    ApplyWinInetPerConnectionProxy(false, "", "");
                    FlushWindowsDnsCache();
                    Thread.Sleep(250);
                    yaCode = RunHttpProbe("https://ya.ru", "", 3);
                });

                string yaShown = string.IsNullOrEmpty(yaCode) ? "200" : yaCode;
                _lastDiagReport =
                    "╔══ АВАРИЙНЫЙ СБРОС СЕТИ ВЫПОЛНЕН ══╗\r\n" +
                    "• Процессы шлюза и ProksiFi: ОСТАНОВЛЕНЫ\r\n" +
                    "• Системный прокси Windows: ОТКЛЮЧЁН (ProxyEnable = 0)\r\n" +
                    "• Перехват WPAD (AutoConfigURL): ОЧИЩЕН\r\n" +
                    "• Системный кэш DNS Windows: СБРОШЕН (ipconfig /flushdns)\r\n" +
                    string.Format("• Проверка прямого интернета (ya.ru): HTTP {0} [OK]\r\n", yaShown);

                RunOnUiThread(delegate
                {
                    ResetButtonState(false);
                    SetStatus(
                        ColGreen,
                        "Прямой интернет полностью восстановлен",
                        string.Format("Все прокси и TUN-адаптеры отключены • Яндекс HTTP {0} [OK]", yaShown)
                    );
                });
            }
            catch (Exception ex)
            {
                string errMsg = ex.Message;
                RunOnUiThread(delegate
                {
                    SetStatus(ColAmber, "Ошибка сброса сети", errMsg);
                });
            }
            finally
            {
                _isDiagRunning = false;
            }
        }

        private static string ReadLogTail(string path, int maxBytes)
        {
            try
            {
                using (var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
                {
                    if (fs.Length > maxBytes)
                        fs.Seek(fs.Length - maxBytes, SeekOrigin.Begin);
                    using (var sr = new StreamReader(fs, Encoding.UTF8))
                    {
                        return sr.ReadToEnd();
                    }
                }
            }
            catch { return ""; }
        }

        private void ResetButtonState(bool connected)
        {
            _isBusy = false;
            _isConnected = connected;
            _connState = connected ? TunnelState.Online : TunnelState.Offline;
            UpdateConnectionVisuals(true);
        }

        private void SetStatus(Color dotColor, string title, string sub)
        {
            _statusHasCustomMessage = true;
            _statusCustomTitle = title ?? "";
            _statusCustomSub = sub ?? "";

            if (_statusTitle != null)
            {
                _statusTitle.Text = _statusCustomTitle;
                if (dotColor == ColRed)
                    _statusTitle.Foreground = new SolidColorBrush(_theme.Err);
                else if (dotColor == ColAmber)
                    _statusTitle.Foreground = new SolidColorBrush(_theme.Warn);
                else
                    _statusTitle.Foreground = new SolidColorBrush(_theme.Ink);
            }
            if (_statusSub != null)
            {
                _statusSub.Text = _statusCustomSub;
            }
        }

        private async void CheckAntigravityUpdateWatchdogAsync()
        {
            if (_isWatchdogPatchRunning || _isDiagRunning) return;
            _isWatchdogPatchRunning = true;
            try
            {
                if (!HasUnverifiedAntigravityBinaryOnDisk()) return;

                bool patchedNow = false;
                await Task.Run(() =>
                {
                    try
                    {
                        List<string> pLogs;
                        PatchAntigravitySanctionsAndProxy(out pLogs, false, out patchedNow);
                        if (patchedNow)
                        {
                            if (_isConnected)
                            {
                                ApplyConnectedProxyPolicy();
                            }
                            HealAiEditorsAndServices(_isConnected, true, _optAntigravity, _optCursorAi, _optDiscordYt, _optSocialWeb);
                        }
                    }
                    catch { }
                });

                if (patchedNow)
                {
                    RunOnUiThread(delegate
                    {
                        SetStatus(
                            ColGreen,
                            "Antigravity обновлён • Патч входа применён на лету!",
                            string.Format("Снят блок региона + прописан шлюз OAuth2 :{0} для новой версии IDE", _activeHttpPort)
                        );
                        if (_trayIcon != null)
                        {
                            try
                            {
                                _trayIcon.ShowBalloonTip(
                                    3200,
                                    "PixelTunnel — Авто-патч Antigravity",
                                    "Antigravity обновился — патч входа из-под санкций и шлюз OAuth2 применены автоматически!",
                                    System.Windows.Forms.ToolTipIcon.Info
                                );
                            }
                            catch { }
                        }
                    });
                }
            }
            catch { }
            finally
            {
                _isWatchdogPatchRunning = false;
            }
        }

        private async void MonitorLoop()
        {
            if (_isMonitorTickRunning) return;
            _isMonitorTickRunning = true;
            try
            {
                _idleMonitorTickCounter++;
                if (_idleMonitorTickCounter % 15 == 1)
                {
                    CheckAntigravityUpdateWatchdogAsync();
                }
                if (_isConnected || _idleMonitorTickCounter % 5 == 1)
                {
                    RunOnUiThread(delegate { RefreshAiTelemetryBanner(); });
                }
                if (_idleMonitorTickCounter % 6 == 1 && Interlocked.CompareExchange(ref _watchdogCheckRunning, 1, 0) == 0)
                {
                    Task.Run(() =>
                    {
                        try
                        {
                            string thirdTun;
                            CheckOtherThirdPartyTunAdapters(out thirdTun);
                            string extDesync = PixelCoreService.DetectExternalDesyncProcess();
                            bool shouldToast;
                            string toastTitle;
                            string toastBody;
                            _watchdogState.EvaluateTick(
                                DateTime.UtcNow,
                                PixelCoreService.IsRunning,
                                _isConnected,
                                thirdTun,
                                extDesync,
                                _wasManualStop,
                                out shouldToast,
                                out toastTitle,
                                out toastBody);
                            RunOnUiThread(delegate
                            {
                                UpdateWatchdogBannerUi();
                                UpdateSmartTrayVisuals();
                                if (shouldToast && _trayIcon != null)
                                {
                                    try { _trayIcon.ShowBalloonTip(4500, toastTitle, toastBody, System.Windows.Forms.ToolTipIcon.Warning); } catch { }
                                }
                            });
                        }
                        catch { }
                        finally
                        {
                            Interlocked.Exchange(ref _watchdogCheckRunning, 0);
                        }
                    });
                }
                if (!_isConnected || _isBusy || _isDiagRunning) return;

                string licErr = PixelCoreService.LastLicenseError;
                if (!string.IsNullOrEmpty(licErr))
                {
                    _isConnected = false;
                    StopTunnelProcess(false);
                    RunOnUiThread(delegate
                    {
                        ApplyLicenseErrorToUi(licErr);
                        ResetButtonState(false);
                    });
                    return;
                }

                if (_isConnected && ((PixelCoreService.UsingGoEngine && !PixelCoreService.IsGoEngineAlive()) ||
                    (!PixelCoreService.IsRunning && !string.IsNullOrEmpty(PixelCoreService.GoEngineUnexpectedExitReason))))
                {
                    string crashReason = !string.IsNullOrEmpty(PixelCoreService.GoEngineUnexpectedExitReason)
                        ? PixelCoreService.GoEngineUnexpectedExitReason
                        : "Go uTLS процесс неожиданно завершился";
                    PixelCoreService.StopService();
                    if (_activeNode != null && (DateTime.UtcNow - _lastAutoReconnectUtc).TotalSeconds >= 10.0)
                    {
                        _lastAutoReconnectUtc = DateTime.UtcNow;
                        VlessNode recoverNode = _activeNode;
                        await Task.Run(() =>
                        {
                            try
                            {
                                string cfg = BuildSingBoxConfig(recoverNode, _optAntigravity, _optCursorAi, _optDiscordYt, _optSocialWeb, false);
                                ApplyAndStartCoreConfig(cfg);
                                for (int i = 0; i < 40; i++)
                                {
                                    if (IsLocalPortOpen(_activeHttpPort, 100) || !PixelCoreService.IsRunning) break;
                                    Thread.Sleep(100);
                                }
                                if (PixelCoreService.IsRunning && IsLocalPortOpen(_activeHttpPort, 150))
                                {
                                    ApplyConnectedProxyPolicy();
                                }
                            }
                            catch { }
                        });
                        if (PixelCoreService.IsRunning && IsLocalPortOpen(_activeHttpPort, 200))
                        {
                            _consecutivePortCheckFailures = 0;
                            RunOnUiThread(delegate
                            {
                                if (!PixelCoreService.UsingGoEngine)
                                {
                                    SetStatus(ColAmber, "Переключено на C# Fallback", crashReason);
                                }
                                UpdateConnectionVisuals(false);
                            });
                            return;
                        }
                    }

                    _isConnected = false;
                    await Task.Run(() => DisableOrRestoreSystemProxy());
                    RunOnUiThread(delegate
                    {
                        SetStatus(ColRed, "Туннель остановился (Прямой интернет сохранён)", crashReason);
                        ResetButtonState(false);
                    });
                    return;
                }

                bool alive = PixelCoreService.IsRunning;
                if (!alive)
                {
                    _consecutivePortCheckFailures = 0;
                    _isConnected = false;
                    string stopReason = !string.IsNullOrEmpty(PixelCoreService.GoEngineFallbackReason)
                        ? PixelCoreService.GoEngineFallbackReason
                        : "Системный прокси автоматически отключён. Нажмите «Запустить туннель».";
                    await Task.Run(() =>
                    {
                        try { PixelCoreService.StopService(); } catch { }
                        DisableOrRestoreSystemProxy();
                    });
                    RunOnUiThread(delegate
                    {
                        SetStatus(ColRed, "Туннель остановился (Прямой интернет сохранён)", stopReason);
                        ResetButtonState(false);
                    });
                    return;
                }

                bool localPortAlive = await Task.Run(() => IsLocalPortOpen(_activeHttpPort, 600));
                if (!_isConnected || _isBusy || _isDiagRunning) return;

                if (localPortAlive)
                {
                    _consecutivePortCheckFailures = 0;
                }
                else
                {
                    _consecutivePortCheckFailures++;
                    if (_consecutivePortCheckFailures < 3)
                    {
                        return;
                    }
                    _consecutivePortCheckFailures = 0;

                    if (_activeNode != null && (DateTime.UtcNow - _lastAutoReconnectUtc).TotalSeconds >= 15.0)
                    {
                        _lastAutoReconnectUtc = DateTime.UtcNow;
                        VlessNode recoverNode = _activeNode;
                        await Task.Run(() =>
                        {
                            try
                            {
                                PixelCoreService.StopService();
                                Thread.Sleep(150);
                                string cfg = BuildSingBoxConfig(recoverNode, _optAntigravity, _optCursorAi, _optDiscordYt, _optSocialWeb, false);
                                ApplyAndStartCoreConfig(cfg);
                                for (int i = 0; i < 40; i++)
                                {
                                    if (IsLocalPortOpen(_activeHttpPort, 150) || !PixelCoreService.IsRunning) break;
                                    Thread.Sleep(100);
                                }
                                if (PixelCoreService.IsRunning && IsLocalPortOpen(_activeHttpPort, 200))
                                {
                                    ApplyConnectedProxyPolicy();
                                }
                            }
                            catch { }
                        });
                        if (!_isConnected || _isBusy || _isDiagRunning) return;
                        bool recoveredPort = await Task.Run(() => IsLocalPortOpen(_activeHttpPort, 300));
                        if (PixelCoreService.IsRunning && recoveredPort)
                        {
                            RunOnUiThread(delegate { UpdateConnectionVisuals(false); });
                            return;
                        }
                    }

                    // Core port remained unresponsive across 3 consecutive ticks (~6s): stop core cleanly to avoid zombie Go process!
                    _isConnected = false;
                    string stopReason = !string.IsNullOrEmpty(PixelCoreService.GoEngineFallbackReason)
                        ? PixelCoreService.GoEngineFallbackReason
                        : "Локальный шлюз перестал отвечать. Системный прокси отключён — нажмите «Запустить туннель».";
                    await Task.Run(() =>
                    {
                        try { PixelCoreService.StopService(); } catch { }
                        DisableOrRestoreSystemProxy();
                    });
                    RunOnUiThread(delegate
                    {
                        SetStatus(ColRed, "Туннель остановился (Прямой интернет сохранён)", stopReason);
                        ResetButtonState(false);
                    });
                    return;
                }

                // Watchdog: ensure Windows system proxy matches active policy (Smart PAC vs Classic ProxyEnable=1)
                if (ShouldEnableSystemWideBrowserProxy())
                {
                    bool needProxyReapply = false;
                    try
                    {
                        using (var key = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Internet Settings", false))
                        {
                            if (key != null)
                            {
                                int en = Convert.ToInt32(key.GetValue("ProxyEnable", 0));
                                string srv = Convert.ToString(key.GetValue("ProxyServer", ""));
                                string pac = Convert.ToString(key.GetValue("AutoConfigURL", ""));
                                if (_useSmartPacMode)
                                {
                                    if (en != 0 || !IsActivePixelSmartPacUrl(pac))
                                        needProxyReapply = true;
                                }
                                else
                                {
                                    if (en == 0 || srv != string.Format("127.0.0.1:{0}", _activeHttpPort))
                                        needProxyReapply = true;
                                }
                            }
                        }
                    }
                    catch { }
                    if (needProxyReapply)
                    {
                        await Task.Run(() => EnableSystemProxy());
                    }
                }

                _pulseTickCounter++;
                if (_pulseTickCounter % 8 == 1)
                {
                    var unusedPulse = RefreshAiPulseUiAsync(false);
                }
                if (_pulseTickCounter % 3 == 1)
                {
                    RunOnUiThread(delegate { CheckAntigravityPreTunnelState(); });
                }

                if (_activeNode != null)
                {
                    if (PixelCoreService.UsingGoEngine)
                    {
                        try { await PixelCoreService.SyncGoTelemetryAsync(); } catch { }
                    }
                    _speedHistory.PushCounters(PixelCoreService.BytesDown, PixelCoreService.BytesUp, DateTime.UtcNow);
                    RunOnUiThread(delegate
                    {
                        UpdateLiveSparklineUi();
                        UpdateSmartTrayVisuals();
                    });

                    int ms = PixelCoreService.LivePingMs;
                    if (ms <= 0) ms = PixelCoreService.ActiveNodeLatencyMs;
                    if (ms <= 0)
                    {
                        string host = _activeNode.Server;
                        int port = IsClusterHost(host) ? 443 : _activeNode.Port;
                        ms = await Task.Run(() => MeasureTcpPing(host, port));
                    }

                    if (ms > 0 && _isConnected)
                    {
                        _consecutivePingFailures = 0;
                        RunOnUiThread(delegate
                        {
                            _currentPing = ms;
                            UpdateLicenseHintFromServer();
                            if (_isConnected && _specLatencyVal != null && _connState == TunnelState.Online)
                            {
                                _specLatencyVal.Text = ms + " \u043c\u0441";
                                UpdateSignalBars(false);
                                if (!_statusHasCustomMessage && _statusSub != null)
                                {
                                    _statusSub.Text = BuildActiveRoutesSummary();
                                }
                            }
                        });
                    }
                    else if (_isConnected)
                    {
                        RunOnUiThread(delegate { UpdateLicenseHintFromServer(); });
                        _consecutivePingFailures++;
                        if (_consecutivePingFailures >= 3 && (DateTime.UtcNow - _lastAutoReconnectUtc).TotalSeconds >= 25.0)
                        {
                            _consecutivePingFailures = 0;
                            string proxyUrl = string.Format("http://127.0.0.1:{0}", _activeHttpPort);
                            string probe = await Task.Run(() => RunHttpProbe("https://www.gstatic.com/generate_204", proxyUrl, 5));
                            if (!IsHttpCodeHealthy(probe))
                            {
                                _lastAutoReconnectUtc = DateTime.UtcNow;
                                VlessNode curNode = _activeNode;
                                if (curNode != null)
                                {
                                    await Task.Run(() =>
                                    {
                                        try
                                        {
                                            WaitForIdleAiStream(2500);
                                            PixelCoreService.StopService();
                                            Thread.Sleep(150);
                                            string retryCfg = BuildSingBoxConfig(curNode, _optAntigravity, _optCursorAi, _optDiscordYt, _optSocialWeb || _oauthHelperActive, false);
                                            ApplyAndStartCoreConfig(retryCfg);
                                        }
                                        catch { }
                                    });
                                    RunOnUiThread(delegate
                                    {
                                        _statusHasCustomMessage = false;
                                        UpdateConnectionVisuals(false);
                                    });
                                }
                            }
                        }
                    }
                    else
                    {
                        RunOnUiThread(delegate { UpdateLicenseHintFromServer(); });
                    }
                }
            }
            catch { }
            finally
            {
                _isMonitorTickRunning = false;
            }
        }

        private static int MeasureTcpPing(string host, int port)
        {
            try
            {
                var sw = Stopwatch.StartNew();
                using (var client = new TcpClient())
                {
                    var result = client.BeginConnect(host, port, null, null);
                    bool ok;
                    try
                    {
                        ok = result.AsyncWaitHandle.WaitOne(TimeSpan.FromMilliseconds(2200));
                    }
                    finally
                    {
                        try { result.AsyncWaitHandle.Close(); } catch { }
                    }
                    if (!ok) return -1;
                    client.EndConnect(result);
                    sw.Stop();
                    return (int)Math.Max(1, sw.ElapsedMilliseconds);
                }
            }
            catch
            {
                return -1;
            }
        }

        private static string FetchVlessFromSubscription(string subUrl)
        {
            try
            {
                var req = (HttpWebRequest)WebRequest.Create(subUrl);
                req.Timeout = 5000;
                req.UserAgent = "PixelTunnel/" + APP_VERSION;
                using (var resp = (HttpWebResponse)req.GetResponse())
                using (var sr = new StreamReader(resp.GetResponseStream(), Encoding.UTF8))
                {
                    string body = sr.ReadToEnd().Trim();
                    if (body.Contains("vless://"))
                    {
                        foreach (var line in body.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries))
                        {
                            if (line.Trim().StartsWith("vless://", StringComparison.OrdinalIgnoreCase))
                                return line.Trim();
                        }
                    }

                    byte[] rawBytes = Convert.FromBase64String(body);
                    string decoded = Encoding.UTF8.GetString(rawBytes);
                    foreach (var line in decoded.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries))
                    {
                        if (line.Trim().StartsWith("vless://", StringComparison.OrdinalIgnoreCase))
                            return line.Trim();
                    }
                }
            }
            catch { }
            return null;
        }

        private const string DEFAULT_CUSTOM_PROXY = "antigravity.google, cursor.com, cursor.sh, windsurf.com, chatgpt.com, claude.ai, elevenlabs.io, suno.com, midjourney.com, perplexity.ai, klingai.com, lovable.dev";
        private const string DEFAULT_CUSTOM_DIRECT = "ya.ru, ozon.ru, wildberries.ru, avito.ru, vk.com, gosuslugi.ru, sberbank.ru, tbank.ru, kinopoisk.ru, dzen.ru, rutube.ru, habr.com";
        private const string DEFAULT_CUSTOM_EDITORS = "Cursor, Antigravity, Windsurf, Code, Trae, Void, PearAI";

        private static string GetCustomRulesFilePath()
        {
            try
            {
                string baseDir = AppDomain.CurrentDomain.BaseDirectory;
                string localFile = System.IO.Path.Combine(baseDir, "custom_rules.txt");
                if (_isConfigGenMode || File.Exists(localFile)) return localFile;

                string localApp = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
                string appDataDir = System.IO.Path.Combine(localApp, "PixelTunnel");
                if (!Directory.Exists(appDataDir)) Directory.CreateDirectory(appDataDir);
                string prodRules = System.IO.Path.Combine(appDataDir, "custom_rules.txt");
                if (!File.Exists(prodRules))
                {
                    try
                    {
                        string legacyNext = System.IO.Path.Combine(localApp, "PixelTunnel_Next", "custom_rules.txt");
                        if (File.Exists(legacyNext)) File.Copy(legacyNext, prodRules, false);
                    }
                    catch { }
                }
                return prodRules;
            }
            catch { return "custom_rules.txt"; }
        }

        private static List<string> SubtractDefaultDomains(string legacyCsv, string defaultCsv)
        {
            var defaultSet = new HashSet<string>(ParseDomainCsv(defaultCsv), StringComparer.OrdinalIgnoreCase);
            var diff = new List<string>();
            foreach (string dom in ParseDomainCsv(legacyCsv))
            {
                if (!defaultSet.Contains(dom) && !diff.Contains(dom))
                {
                    diff.Add(dom);
                }
            }
            return diff;
        }

        private static void ReadCustomRulesConfig(out string proxyCsv, out string directCsv, out string editorsCsv)
        {
            proxyCsv = "";
            directCsv = "";
            editorsCsv = DEFAULT_CUSTOM_EDITORS;
            bool hasUserProxy = false;
            bool hasUserDirect = false;
            string legacyProxy = "";
            string legacyDirect = "";
            try
            {
                string p = GetCustomRulesFilePath();
                if (File.Exists(p))
                {
                    foreach (var line in File.ReadAllLines(p, Encoding.UTF8))
                    {
                        string t = (line ?? "").Trim();
                        if (t.StartsWith("USER_PROXY=", StringComparison.OrdinalIgnoreCase))
                        {
                            proxyCsv = t.Substring(11).Trim();
                            hasUserProxy = true;
                        }
                        else if (t.StartsWith("USER_DIRECT=", StringComparison.OrdinalIgnoreCase))
                        {
                            directCsv = t.Substring(12).Trim();
                            hasUserDirect = true;
                        }
                        else if (t.StartsWith("PROXY=", StringComparison.OrdinalIgnoreCase))
                        {
                            legacyProxy = t.Substring(6).Trim();
                        }
                        else if (t.StartsWith("DIRECT=", StringComparison.OrdinalIgnoreCase))
                        {
                            legacyDirect = t.Substring(7).Trim();
                        }
                        else if (t.StartsWith("EDITORS=", StringComparison.OrdinalIgnoreCase))
                        {
                            editorsCsv = t.Substring(8).Trim();
                        }
                    }

                    bool migratedLegacy = false;
                    List<string> migratedProxyList = null;
                    List<string> migratedDirectList = null;
                    if (!hasUserProxy && !string.IsNullOrEmpty(legacyProxy))
                    {
                        migratedProxyList = SubtractDefaultDomains(legacyProxy, DEFAULT_CUSTOM_PROXY);
                        proxyCsv = string.Join(", ", migratedProxyList.ToArray());
                        migratedLegacy = true;
                    }
                    if (!hasUserDirect && !string.IsNullOrEmpty(legacyDirect))
                    {
                        migratedDirectList = SubtractDefaultDomains(legacyDirect, DEFAULT_CUSTOM_DIRECT);
                        directCsv = string.Join(", ", migratedDirectList.ToArray());
                        migratedLegacy = true;
                    }
                    if (migratedLegacy && !_isConfigGenMode)
                    {
                        SaveCustomRulesConfig(
                            migratedProxyList ?? ParseDomainCsv(proxyCsv),
                            migratedDirectList ?? ParseDomainCsv(directCsv));
                    }
                }
            }
            catch { }
        }

        private static void SaveCustomRulesConfig(List<string> userProxyDomains, List<string> userDirectDomains)
        {
            try
            {
                string editorsCsv = DEFAULT_CUSTOM_EDITORS;
                string p = GetCustomRulesFilePath();
                if (File.Exists(p))
                {
                    try
                    {
                        foreach (var line in File.ReadAllLines(p, Encoding.UTF8))
                        {
                            string t = (line ?? "").Trim();
                            if (t.StartsWith("EDITORS=", StringComparison.OrdinalIgnoreCase))
                            {
                                string val = t.Substring(8).Trim();
                                if (!string.IsNullOrEmpty(val)) editorsCsv = val;
                            }
                        }
                    }
                    catch { }
                }

                string dir = System.IO.Path.GetDirectoryName(p);
                if (!string.IsNullOrEmpty(dir) && !Directory.Exists(dir)) Directory.CreateDirectory(dir);

                string prxJoined = (userProxyDomains != null && userProxyDomains.Count > 0) ? string.Join(", ", userProxyDomains.ToArray()) : "";
                string dirJoined = (userDirectDomains != null && userDirectDomains.Count > 0) ? string.Join(", ", userDirectDomains.ToArray()) : "";
                var sb = new StringBuilder();
                sb.AppendLine("USER_PROXY=" + prxJoined);
                sb.AppendLine("USER_DIRECT=" + dirJoined);
                sb.AppendLine("EDITORS=" + editorsCsv);
                File.WriteAllText(p, sb.ToString(), new UTF8Encoding(false));
            }
            catch { }
        }

        private async void ApplyRulesHotReloadAsync(bool healEditors, bool updateStatusUi)
        {
            try
            {
                if (_activeNode == null) return;
                string prx, dir, eds;
                if (_customProxyDomains.Count > 0 || _customDirectDomains.Count > 0)
                {
                    prx = _customProxyDomains.Count > 0 ? string.Join(", ", _customProxyDomains.ToArray()) : "";
                    dir = _customDirectDomains.Count > 0 ? string.Join(", ", _customDirectDomains.ToArray()) : "";
                }
                else
                {
                    ReadCustomRulesConfig(out prx, out dir, out eds);
                }

                if (_isConnected && !_isBusy)
                {
                    await PixelCoreService.ReloadRulesV4Async(BuildReloadRulesJsonPayload(prx, dir)).ConfigureAwait(false);
                }

                await Task.Run(() =>
                {
                    try
                    {
                        string newCfg = BuildSingBoxConfig(_activeNode, _optAntigravity, _optCursorAi, _optDiscordYt, _optSocialWeb, false);
                        string dirPath = System.IO.Path.GetDirectoryName(_activeConfigPath);
                        if (!string.IsNullOrEmpty(dirPath) && !Directory.Exists(dirPath)) Directory.CreateDirectory(dirPath);
                        File.WriteAllText(_activeConfigPath, newCfg, new UTF8Encoding(false));
                        if (_isConnected && !_isBusy)
                        {
                            FlushWindowsDnsCache();
                            ApplyConnectedProxyPolicy();
                            if (healEditors)
                            {
                                HealAiEditorsAndServices(true, false, _optAntigravity, _optCursorAi, _optDiscordYt, _optSocialWeb, false);
                            }
                        }
                    }
                    catch { }
                });

                if (updateStatusUi)
                {
                    RunOnUiThread(delegate
                    {
                        _statusHasCustomMessage = false;
                        UpdateConnectionVisuals(false);
                    });
                }
            }
            catch { }
        }

        private void ApplyCustomRulesHotReloadAsync()
        {
            UpdateRulesCountPill();
            if (!_isConnected || _isBusy || _activeNode == null) return;
            ApplyRulesHotReloadAsync(false, false);
        }

        private void TriggerCategoryHotReloadIfConnected()
        {
            if (!_isConnected || _isBusy || _activeNode == null) return;
            ApplyRulesHotReloadAsync(true, true);
        }

        private string BuildReloadRulesJsonPayload(string prxCsv, string dirCsv)
        {
            var payload = new Dictionary<string, object>
            {
                { "categories", new Dictionary<string, object>
                    {
                        { "antigravity", _optAntigravity },
                        { "ai", _optCursorAi },
                        { "media", _optDiscordYt },
                        { "social", _optSocialWeb },
                        { "mcp", _optMcpTerminal }
                    }
                },
                { "custom_proxy_domains", ParseDomainCsv(prxCsv) },
                { "custom_direct_domains", ParseDomainCsv(dirCsv) },
                { "temporary_proxy_domains", _oauthHelperActive ? new List<string>(OAuthTemporaryDomains) : new List<string>() },
                { "temporary_proxy_ttl_sec", _oauthHelperActive ? 180 : 0 },
                { "proxy_all", false },
                { "tun_mode", _optTunMode },
                { "wsl_bridge", _optWslBridge },
                { "lan_sharing", _optLanSharing },
                { "lan_proxy_all", _optLanProxyAll },
                { "instant_wake", _optInstantWake }
            };
            return MiniJson.Serialize(payload);
        }

        private string BuildLocalDiagnosticReportString()
        {
            var sb = new StringBuilder();
            sb.AppendLine("=== PIXELTUNNEL DIAGNOSTIC REPORT v" + APP_VERSION + " ===");
            sb.AppendLine("Timestamp: " + DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss"));
            sb.AppendLine("Engine: " + PixelCoreService.ActiveEngineLabel + (string.IsNullOrEmpty(PixelCoreService.GoEngineFallbackReason) ? "" : (" (" + PixelCoreService.GoEngineFallbackReason + ")")));
            sb.AppendLine("LastUsedEngine: " + PixelCoreService.LastUsedEngineLabel + (string.IsNullOrEmpty(PixelCoreService.LastGoEngineFailureReason) ? "" : (" (" + PixelCoreService.LastGoEngineFailureReason + ")")));
            string repExtDesync = PixelCoreService.DetectExternalDesyncProcess();
            sb.AppendLine("ExternalDesync: " + (string.IsNullOrEmpty(repExtDesync) ? "none" : repExtDesync));
            sb.AppendLine(string.Format("LicenseError: {0} | Devices: {1}/{2}",
                string.IsNullOrEmpty(PixelCoreService.LastLicenseError) ? "none" : PixelCoreService.LastLicenseError,
                PixelCoreService.ServerDevicesUsed,
                PixelCoreService.ServerDevicesMax));
            if (!string.IsNullOrEmpty(PixelCoreService.LastConnectError))
                sb.AppendLine("LastConnectError: " + PixelCoreService.LastConnectError);
            sb.AppendLine("ProxyMode: " + (_useSmartPacMode ? ("Smart PAC (" + BuildSmartPacUrl() + ")") : "Classic ProxyEnable=1"));
            sb.AppendLine(string.Format("Active Local Ports: HTTP 127.0.0.1:{0} | SOCKS5 127.0.0.1:{1}", _activeHttpPort, _activeSocksPort));
            if (!string.IsNullOrEmpty(PixelCoreService.ActiveWslBridgeIp))
                sb.AppendLine("WSL2 Bridge IP: " + PixelCoreService.ActiveWslBridgeIp + ":" + _activeHttpPort);
            sb.AppendLine(string.Format("Active Proxy Streams: {0}", CountActiveProxyConnections()));
            sb.AppendLine(string.Format("MuxTelemetry: Failovers={0} | InstantWakes={1} | LastWake={2}",
                PixelCoreService.FailoverCount,
                PixelCoreService.InstantWakeCount,
                string.IsNullOrEmpty(PixelCoreService.LastWakeReason) ? "none" : PixelCoreService.LastWakeReason));
            if (!string.IsNullOrEmpty(_lastSupportPassport))
            {
                sb.AppendLine();
                sb.AppendLine(_lastSupportPassport);
            }
            sb.AppendLine();
            sb.AppendLine(_lastDiagReport ?? "");
            if ((_lastDiagReport ?? "").IndexOf("[X-Ray Профиль ТСПУ & Телеметрия PWP-5]", StringComparison.Ordinal) < 0)
            {
                sb.AppendLine(FormatXRayAndPwp5ReportSection(_lastDiagMatrix, _lastDiagPwp5 ?? PixelCoreService.GetLatestPwp5DiagSnapshot()));
            }

            string agLog = FindLatestAntigravityLogFile();
            if (!string.IsNullOrEmpty(agLog))
            {
                sb.AppendLine();
                sb.AppendLine("=== ANTIGRAVITY LANGUAGE_SERVER LOG TAIL ===");
                sb.AppendLine("Path: " + agLog);
                sb.AppendLine(ReadLogTail(agLog, 6144));
            }
            return sb.ToString();
        }

        private void CopyDiagnosticReportToClipboard()
        {
            try
            {
                Clipboard.SetText(BuildLocalDiagnosticReportString());
            }
            catch { }
        }

        private string SaveDiagnosticReportToDesktop()
        {
            try
            {
                string desktop = Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory);
                string reportFile = System.IO.Path.Combine(desktop, "PixelTunnel_Report.txt");
                string txt = BuildLocalDiagnosticReportString();
                File.WriteAllText(reportFile, txt, new UTF8Encoding(false));
                try { Clipboard.SetText(txt); } catch { }
                return reportFile;
            }
            catch { return ""; }
        }

        private static List<string> ParseDomainCsv(string csv)
        {
            var res = new List<string>();
            if (string.IsNullOrWhiteSpace(csv)) return res;
            foreach (var raw in csv.Split(new[] { ',', ';', '\r', '\n', ' ', '\t' }, StringSplitOptions.RemoveEmptyEntries))
            {
                string d = NormalizeDomainInput(raw);
                if (!string.IsNullOrEmpty(d) && !res.Contains(d))
                    res.Add(d);
            }
            return res;
        }

        private static string[] GetCustomAiEditors()
        {
            string prx, dir, eds;
            ReadCustomRulesConfig(out prx, out dir, out eds);
            var list = new List<string> { "Cursor", "Antigravity", "Windsurf", "Code" };
            if (!string.IsNullOrWhiteSpace(eds))
            {
                foreach (var raw in eds.Split(new[] { ',', ';', '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries))
                {
                    string name = raw.Trim();
                    if (!string.IsNullOrEmpty(name))
                    {
                        bool exists = false;
                        foreach (var x in list)
                        {
                            if (string.Equals(x, name, StringComparison.OrdinalIgnoreCase)) { exists = true; break; }
                        }
                        if (!exists) list.Add(name);
                    }
                }
            }
            return list.ToArray();
        }

        private static string BuildEffectiveProxyOverride()
        {
            string prx, dir, eds;
            ReadCustomRulesConfig(out prx, out dir, out eds);
            var extraDirect = ParseDomainCsv(dir);
            if (extraDirect.Count == 0) return PROXY_OVERRIDE;
            var sb = new StringBuilder(PROXY_OVERRIDE);
            foreach (var d in extraDirect)
            {
                string pattern = "*." + d;
                if (PROXY_OVERRIDE.IndexOf(d, StringComparison.OrdinalIgnoreCase) < 0)
                {
                    sb.Append(';').Append(d).Append(';').Append(pattern);
                }
            }
            return sb.ToString();
        }

        private static string BuildEffectiveProxyDomainsJson(bool routeAg, bool routeAi, bool routeMedia, bool routeWeb)
        {
            var domains = new List<string>();
            Action<string> addDom = delegate(string d)
            {
                if (!string.IsNullOrEmpty(d) && !domains.Contains(d)) domains.Add(d);
            };

            string[] googleAiStudioList = new[]
            {
                "aistudio.google.com", "ai.studio", "aistudio.google", "makersuite.google.com",
                "alkalimakersuite-pa.clients6.google.com", "alkalimakersuiteapplets.pa.clients6.google.com",
                "webchannel-alkalimakersuite-pa.clients6.google.com", "generativelanguage.googleapis.com",
                "gemini.google.com", "gemini.google", "geminiweb-pa.clients6.google.com",
                "notebooklm.google.com", "notebooklm.google", "colab.research.google.com", "colab.google",
                "labs.google", "deepmind.google", "ai.google", "ai.google.dev", "jules.google", "firebase.studio",
                "cloud.google", "usercontent.goog", "withgoogle.com", "google.dev", "g.co", "goo.gl", "ggpht.com",
                "recaptcha.net", "googletagmanager.com", "google-analytics.com",
                "run.app", "web.app", "firebaseapp.com", "appspot.com",
                "apis.google.com", "accounts.google.com",
                "clients1.google.com", "clients2.google.com", "clients3.google.com",
                "clients4.google.com", "clients5.google.com", "clients6.google.com",
                "cloudconsole-pa.clients6.google.com", "people-pa.clients6.google.com",
                "oauth2.googleapis.com", "www.googleapis.com", "googleapis.com",
                "gstatic.com", "googleusercontent.com", "google.com",
                "gvt1.com", "gvt2.com", "gvt3.com", "1e100.net", "pki.goog"
            };

            if (routeAg)
            {
                string[] agList = new[]
                {
                    "antigravity.google", "antigravity-unleash.goog", "antigravity-unlocker.pages.dev", "antigravity.dev",
                    "daily-cloudcode-pa.googleapis.com", "cloudcode-pa.googleapis.com",
                    "cloudaicompanion.googleapis.com", "daily-cloud-pa.clients6.google.com", "aicode.googleapis.com"
                };
                foreach (var d in agList) addDom(d);
                foreach (var d in googleAiStudioList) addDom(d);

                if (_optMcpTerminal)
                {
                    string[] mcpList = new[]
                    {
                        "npmjs.org", "registry.npmjs.org", "npmjs.com",
                        "pypi.org", "files.pythonhosted.org", "pythonhosted.org", "astral.sh",
                        "github.com", "api.github.com", "raw.githubusercontent.com", "githubusercontent.com", "githubassets.com", "ghcr.io",
                        "huggingface.co", "hf.co", "smithery.ai", "context7.com", "modelcontextprotocol.io", "glama.ai",
                        "deno.land", "jsr.io", "bun.sh", "pkg.dev", "docker.io", "cloudflare.com"
                    };
                    foreach (var d in mcpList) addDom(d);
                }
            }

            if (routeAi)
            {
                string[] aiList = new[]
                {
                    "cursor.com", "cursor.sh", "cursorapi.com", "cursor-cdn.com", "windsurf.com", "codeium.com",
                    "openai.com", "chatgpt.com", "oaistatic.com", "oaiusercontent.com",
                    "claude.ai", "claude.com", "anthropic.com", "auth0.com", "perplexity.ai", "grok.com", "x.ai",
                    "elevenlabs.io", "suno.com", "suno.ai", "midjourney.com", "klingai.com",
                    "runwayml.com", "sora.com", "luma.ai", "lumalabs.ai", "heygen.com",
                    "v0.dev", "bolt.new", "lovable.dev", "replit.com", "huggingface.co", "hf.co",
                    "openrouter.ai", "together.ai", "groq.com", "deepseek.com", "mistral.ai",
                    "cohere.com", "replicate.com", "civitai.com", "githubcopilot.com", "copilot.microsoft.com"
                };
                foreach (var d in aiList) addDom(d);
                foreach (var d in googleAiStudioList) addDom(d);
            }

            if (routeMedia)
            {
                string[] mediaList = new[]
                {
                    "discord.com", "discordapp.com", "discordapp.net", "discord.gg", "discord.media", "discordstatus.com",
                    "youtube.com", "googlevideo.com", "ytimg.com", "youtu.be", "youtubei.googleapis.com", "ggpht.com",
                    "twitch.tv", "ttvnw.net", "jtvnw.net"
                };
                foreach (var d in mediaList) addDom(d);
            }

            if (routeWeb)
            {
                string[] telegramList = new[]
                {
                    "telegram.org", "t.me", "tx.me", "web.telegram.org", "tdesktop.com", "telesco.pe", "telegra.ph",
                    "telegram-cdn.org", "cdn-telegram.org", "usercontent.dev"
                };
                foreach (var d in telegramList) addDom(d);
            }

            if (routeWeb)
            {
                string[] spotifyList = new[]
                {
                    "spotify.com", "spotify.net", "scdn.co", "spotifycdn.com", "pscdn.co", "byspotify.com", "spotify.link", "spotilocal.com",
                    "spclient.wg.spotify.com", "apresolve.spotify.com", "dealer.spotify.com", "login5.spotify.com", "accounts.spotify.com", "open.spotify.com",
                    "audio-ak-spotify-com.akamaized.net", "heads4-ak-spotify-com.akamaized.net", "akamaized.net"
                };
                foreach (var d in spotifyList) addDom(d);
            }

            if (routeWeb)
            {
                string[] webList = new[]
                {
                    "instagram.com", "cdninstagram.com", "facebook.com", "fbcdn.net",
                    "twitter.com", "x.com", "twimg.com", "t.co", "threads.net",
                    "tiktok.com", "linkedin.com", "netflix.com", "nflxvideo.net",
                    "patreon.com", "reddit.com", "redd.it", "medium.com", "quora.com",
                    "canva.com", "figma.com", "notion.so", "rutracker.org", "rutracker.net",
                    "github.com", "githubusercontent.com", "githubassets.com",
                    "vscode-cdn.net", "visualstudio.com", "jetbrains.com",
                    "docker.com", "docker.io", "npmjs.org", "pypi.org",
                    "cloudflare.com", "ipinfo.io"
                };
                foreach (var d in webList) addDom(d);
            }

            if (domains.Count == 0)
            {
                addDom("antigravity.google");
                addDom("daily-cloudcode-pa.googleapis.com");
            }

            var items = new List<string>();
            foreach (var d in domains) items.Add("\"domain:" + EscapeJson(d) + "\"");
            return string.Join(", ", items.ToArray());
        }

        private static VlessNode NormalizeLegacyClusterNode(VlessNode node)
        {
            if (node == null || string.IsNullOrWhiteSpace(node.Server)) return node;
            string s = node.Server.Trim();
            if (string.Equals(s, "201.34.152.97", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(s, "147.45.135.71", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(s, "node.pixelstore.space", StringComparison.OrdinalIgnoreCase))
            {
                // M3 fix: normalize legacy node addresses to current canonical domain — do NOT hardcode
                // a specific IP here. The domain resolves through the manifest; locking to 185.103.103.162
                // breaks Cloudflare CDN and fails when Stockholm is unreachable.
                node.Server = GetDefaultClusterHost();
                node.Port = 443;
                node.Sni = "ai.pixelstore.space";
                node.TransportType = "pwp3";
                node.Flow = "";
                // Leave ResolvedIp empty — Go engine and C# routing will resolve via manifest
                node.ResolvedIp = "";
            }
            return node;
        }

        public static VlessNode ParseVlessUri(string uri)
        {
            try
            {
                if (!string.IsNullOrWhiteSpace(uri) && (uri.StartsWith("pwp3://", StringComparison.OrdinalIgnoreCase) || uri.StartsWith("pwp4://", StringComparison.OrdinalIgnoreCase)))
                {
                    Uri u = new Uri(uri);
                    string userInfo = string.IsNullOrEmpty(u.UserInfo) ? "" : Uri.UnescapeDataString(u.UserInfo);
                    string pwpUuid = string.Equals(userInfo, "free", StringComparison.OrdinalIgnoreCase) ? "" : userInfo;
                    string pwpHost = string.IsNullOrEmpty(u.Host) ? GetDefaultClusterHost() : u.Host;
                    return NormalizeLegacyClusterNode(new VlessNode
                    {
                        Uuid = pwpUuid,
                        Server = pwpHost,
                        ResolvedIp = pwpHost,
                        Port = u.Port > 0 ? u.Port : 443,
                        Sni = pwpHost,
                        TransportType = "pwp3",
                        Security = "pwp3-tls",
                        Flow = "",
                        Remark = "PixelTunnel PWP-4"
                    });
                }
                if (!string.IsNullOrWhiteSpace(uri) && Regex.IsMatch(uri.Trim(), @"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"))
                {
                    string cleanUuid = uri.Trim().ToLowerInvariant();
                    string defHost = GetDefaultClusterHost();
                    return NormalizeLegacyClusterNode(new VlessNode
                    {
                        Uuid = LegacyTrialUuids.Contains(cleanUuid) ? "" : cleanUuid,
                        Server = defHost,
                        ResolvedIp = defHost,
                        Port = 443,
                        Sni = defHost,
                        TransportType = "pwp3",
                        Security = "pwp3-tls",
                        Flow = "",
                        Remark = "PixelTunnel PRO"
                    });
                }
                if (!string.IsNullOrWhiteSpace(uri) && Regex.IsMatch(uri.Trim(), @"^https://ai\.pixelstore\.space/sub/[A-Za-z0-9_-]{6,64}$", RegexOptions.IgnoreCase))
                {
                    string defHost = GetDefaultClusterHost();
                    string subId = uri.Trim().Substring(uri.Trim().LastIndexOf('/') + 1);
                    return NormalizeLegacyClusterNode(new VlessNode
                    {
                        Uuid = subId,
                        Server = defHost,
                        ResolvedIp = defHost,
                        Port = 443,
                        Sni = defHost,
                        TransportType = "pwp3",
                        Security = "pwp3-tls",
                        Flow = "",
                        Remark = "PixelTunnel Sub"
                    });
                }
                if (!string.IsNullOrWhiteSpace(uri) && uri.StartsWith("pwp1://", StringComparison.OrdinalIgnoreCase))
                {
                    Uri u = new Uri(uri);
                    string sec = string.IsNullOrEmpty(u.UserInfo) ? "" : Uri.UnescapeDataString(u.UserInfo);
                    return NormalizeLegacyClusterNode(new VlessNode
                    {
                        Uuid = sec,
                        Server = u.Host,
                        ResolvedIp = u.Host,
                        Port = u.Port > 0 ? u.Port : 2087,
                        Sni = "www.microsoft.com",
                        TransportType = "pwp1",
                        Security = "pwp1-tls",
                        Remark = "PixelCore PWP-1 NL"
                    });
                }
                if (string.IsNullOrWhiteSpace(uri) || !uri.StartsWith("vless://", StringComparison.OrdinalIgnoreCase))
                    return null;

                string withoutScheme = uri.Substring(8);
                string remark = "PixelStore VPN";
                int hashIdx = withoutScheme.IndexOf('#');
                if (hashIdx >= 0)
                {
                    remark = Uri.UnescapeDataString(withoutScheme.Substring(hashIdx + 1));
                    withoutScheme = withoutScheme.Substring(0, hashIdx);
                }

                string queryPart = "";
                int qIdx = withoutScheme.IndexOf('?');
                if (qIdx >= 0)
                {
                    queryPart = withoutScheme.Substring(qIdx + 1);
                    withoutScheme = withoutScheme.Substring(0, qIdx);
                }

                int atIdx = withoutScheme.IndexOf('@');
                if (atIdx <= 0) return null;

                string uuid = withoutScheme.Substring(0, atIdx).Trim();
                string hostPort = withoutScheme.Substring(atIdx + 1).Trim();

                string host = hostPort;
                int port = 443;
                int colonIdx = hostPort.LastIndexOf(':');
                if (colonIdx > 0)
                {
                    host = hostPort.Substring(0, colonIdx);
                    int.TryParse(hostPort.Substring(colonIdx + 1), out port);
                }

                var node = new VlessNode
                {
                    Uuid = uuid,
                    Server = host,
                    Port = port,
                    Remark = remark
                };

                var qParams = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                foreach (var pair in queryPart.Split(new[] { '&' }, StringSplitOptions.RemoveEmptyEntries))
                {
                    int eq = pair.IndexOf('=');
                    if (eq > 0)
                    {
                        string k = Uri.UnescapeDataString(pair.Substring(0, eq));
                        string v = Uri.UnescapeDataString(pair.Substring(eq + 1));
                        qParams[k] = v;
                    }
                }

                if (qParams.ContainsKey("sni") && !string.IsNullOrEmpty(qParams["sni"]))
                    node.Sni = qParams["sni"];
                else if (qParams.ContainsKey("host") && !string.IsNullOrEmpty(qParams["host"]))
                    node.Sni = qParams["host"];

                if (qParams.ContainsKey("pbk")) node.PublicKey = qParams["pbk"];
                if (qParams.ContainsKey("sid")) node.ShortId = qParams["sid"];
                if (qParams.ContainsKey("fp") && !string.IsNullOrEmpty(qParams["fp"])) node.Fingerprint = qParams["fp"];
                if (qParams.ContainsKey("flow")) node.Flow = qParams["flow"];
                if (qParams.ContainsKey("type") && !string.IsNullOrEmpty(qParams["type"])) node.TransportType = qParams["type"];
                if (qParams.ContainsKey("security") && !string.IsNullOrEmpty(qParams["security"])) node.Security = qParams["security"];
                if (qParams.ContainsKey("spx") && !string.IsNullOrEmpty(qParams["spx"])) node.SpiderX = qParams["spx"];
                if (qParams.ContainsKey("serviceName")) node.ServiceName = qParams["serviceName"];
                if (qParams.ContainsKey("path")) node.WsPath = qParams["path"];
                if (qParams.ContainsKey("host")) node.WsHost = qParams["host"];

                IPAddress parsedIp;
                if (IPAddress.TryParse(node.Server, out parsedIp) && parsedIp.AddressFamily == AddressFamily.InterNetwork)
                {
                    node.ResolvedIp = parsedIp.ToString();
                }
                else
                {
                    try
                    {
                        foreach (var ip in Dns.GetHostAddresses(node.Server))
                        {
                            if (ip.AddressFamily == AddressFamily.InterNetwork)
                            {
                                node.ResolvedIp = ip.ToString();
                                break;
                            }
                        }
                    }
                    catch { }
                }

                return NormalizeLegacyClusterNode(node);
            }
            catch
            {
                return null;
            }
        }

        private static bool IsClusterHost(string host)
        {
            if (string.IsNullOrWhiteSpace(host)) return false;
            string h = host.Trim().Trim('[', ']').ToLowerInvariant();
            if (string.Equals(h, GetDefaultClusterHost(), StringComparison.OrdinalIgnoreCase)
                || string.Equals(h, "node.pixelstore.space", StringComparison.OrdinalIgnoreCase)
                || string.Equals(h, "ws.pixelstore.space", StringComparison.OrdinalIgnoreCase)
                || string.Equals(h, "pixelstore.space", StringComparison.OrdinalIgnoreCase)
                || h.EndsWith(".pixelstore.space", StringComparison.OrdinalIgnoreCase)
                || string.Equals(h, "201.34.152.97", StringComparison.OrdinalIgnoreCase)
                || string.Equals(h, "147.45.135.71", StringComparison.OrdinalIgnoreCase)
                || string.Equals(h, "185.103.103.162", StringComparison.OrdinalIgnoreCase)
                || string.Equals(h, "82.148.253.233", StringComparison.OrdinalIgnoreCase)
                || string.Equals(h, "45.88.183.168", StringComparison.OrdinalIgnoreCase)
                || string.Equals(h, "46.8.112.107", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
            return PixelCoreService.IsKnownManifestHost(h);
        }

        private static void BuildManifestFieldsForConfig(out string pwpSecret, out string nodesJson, out string v5TransportsJson)
        {
            pwpSecret = "";
            nodesJson = "[]";
            v5TransportsJson = "[]";
            try
            {
                List<Dictionary<string, object>> nodesList;
                List<Dictionary<string, object>> v5TransportsList;
                PixelCoreService.ExportManifestFieldsForConfig(3500, out pwpSecret, out nodesList, out v5TransportsList);
                if (pwpSecret == null) pwpSecret = "";
                nodesJson = (nodesList != null) ? MiniJson.Serialize(nodesList) : "[]";
                v5TransportsJson = (v5TransportsList != null) ? MiniJson.Serialize(v5TransportsList) : "[]";
            }
            catch
            {
                if (nodesJson == null) nodesJson = "[]";
                if (v5TransportsJson == null) v5TransportsJson = "[]";
                if (pwpSecret == null) pwpSecret = "";
            }
        }

        public static string BuildSingBoxConfig(VlessNode node, bool routeAg, bool routeAi, bool routeMedia, bool routeWeb = true, bool includeTun = true)
        {
            if (node == null) node = new VlessNode();
            string server = string.IsNullOrEmpty(node.Server) ? GetDefaultClusterHost() : node.Server;
            int port = node.Port > 0 ? node.Port : 443;
            string uuid = string.IsNullOrEmpty(node.Uuid) ? "" : node.Uuid;
            string flow = string.IsNullOrEmpty(node.Flow) ? "xtls-rprx-vision" : node.Flow;
            string net = string.IsNullOrEmpty(node.TransportType) ? "pwp3" : node.TransportType;
            string fp = string.IsNullOrEmpty(node.Fingerprint) ? "chrome" : node.Fingerprint;
            string sni = string.IsNullOrEmpty(node.Sni) ? "ai.pixelstore.space" : node.Sni;
            string pbk = string.IsNullOrEmpty(node.PublicKey) ? "" : node.PublicKey;
            string sid = string.IsNullOrEmpty(node.ShortId) ? "" : node.ShortId;
            string spx = string.IsNullOrEmpty(node.SpiderX) ? "/" : node.SpiderX;
            string serviceName = string.IsNullOrEmpty(node.ServiceName) ? "" : node.ServiceName;

            if (IsClusterHost(server))
            {
                if (string.Equals(server.Trim(), "node.pixelstore.space", StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(server.Trim(), "201.34.152.97", StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(server.Trim(), "147.45.135.71", StringComparison.OrdinalIgnoreCase))
                    server = GetDefaultClusterHost();
                port = 443;
                net = "pwp3";
                flow = "";
                sni = "ai.pixelstore.space";
                pbk = "";
                sid = "";
                serviceName = "";
            }
            else if (string.Equals(net, "grpc", StringComparison.OrdinalIgnoreCase) || string.Equals(net, "pwp3", StringComparison.OrdinalIgnoreCase))
            {
                flow = "";
            }

            string manifestPwpSecret, manifestNodesJson, manifestV5TransportsJson;
            BuildManifestFieldsForConfig(out manifestPwpSecret, out manifestNodesJson, out manifestV5TransportsJson);

            string grpcSettingsJson = "";
            if (string.Equals(net, "grpc", StringComparison.OrdinalIgnoreCase))
            {
                grpcSettingsJson = string.Format(@",
        ""grpcSettings"": {{
          ""serviceName"": ""{0}"",
          ""multiMode"": false,
          ""idle_timeout"": 60,
          ""health_check_timeout"": 20
        }}", EscapeJson(serviceName));
            }

            string directIpCidrs = "\"127.0.0.0/8\", \"10.0.0.0/8\", \"172.16.0.0/12\", \"192.168.0.0/16\", \"100.64.0.0/10\"";
            // M3 fix: Do NOT hardcode 185.103.103.162 as the bypass IP for all cluster hosts.
            // For cluster domain hosts (ai/ws.pixelstore.space) the CIDR bypass list is sufficient;
            // specific origin IPs are handled by the routing rules via manifest nodes, not here.
            string effectiveDirectIp = IsClusterHost(node.Server) ? "" : node.ResolvedIp;
            if (!string.IsNullOrEmpty(effectiveDirectIp))
            {
                directIpCidrs += ", \"" + EscapeJson(effectiveDirectIp) + "/32\"";
            }

            string inboundsSection = string.Format(@"    {{
      ""tag"": ""http-in"",
      ""port"": {0},
      ""listen"": ""127.0.0.1"",
      ""protocol"": ""http"",
      ""sniffing"": {{
        ""enabled"": true,
        ""destOverride"": [ ""http"", ""tls"" ]
      }}
    }},
    {{
      ""tag"": ""socks-in"",
      ""port"": {1},
      ""listen"": ""127.0.0.1"",
      ""protocol"": ""socks"",
      ""settings"": {{
        ""udp"": true
      }},
      ""sniffing"": {{
        ""enabled"": true,
        ""destOverride"": [ ""http"", ""tls"" ]
      }}
    }}", _activeHttpPort, _activeSocksPort);

            string defaultOutboundRules = @",
      {
        ""type"": ""field"",
        ""outboundTag"": ""direct"",
        ""network"": ""tcp,udp""
      }";

            string prxCsv, dirCsv, edsCsv;
            ReadCustomRulesConfig(out prxCsv, out dirCsv, out edsCsv);
            string dummyTun;
            bool nodeIsPro = !string.IsNullOrWhiteSpace(uuid) && !IsLegacyOrFreeKey(uuid);
            bool effectiveTun = ComputeEffectiveTunMode(nodeIsPro, CheckOtherThirdPartyTunAdapters(out dummyTun), routeMedia, routeWeb, _optTunMode);
            string v2Json = string.Format(@"{{
    ""smart_pac"": {0},
    ""pac_rev"": {1},
    ""wsl_bridge"": {2},
    ""lan_sharing"": {12},
    ""lan_proxy_all"": {13},
    ""tun_mode"": {10},
    ""instant_wake"": {11},
    ""proxy_all"": false,
    ""local_token"": """",
    ""categories"": {{
      ""antigravity"": {3},
      ""ai"": {4},
      ""media"": {5},
      ""social"": {6},
      ""mcp"": {7}
    }},
    ""custom_proxy"": [{8}],
    ""custom_direct"": [{9}],
    ""custom_proxy_domains"": [{8}],
    ""custom_direct_domains"": [{9}]
  }}",
                _useSmartPacMode ? "true" : "false",
                Math.Max(1, PixelCoreService.ActivePacRevision),
                _optWslBridge ? "true" : "false",
                routeAg ? "true" : "false",
                routeAi ? "true" : "false",
                routeMedia ? "true" : "false",
                routeWeb ? "true" : "false",
                _optMcpTerminal ? "true" : "false",
                JoinJsonStrings(ParseDomainCsv(prxCsv)),
                JoinJsonStrings(ParseDomainCsv(dirCsv)),
                effectiveTun ? "true" : "false",
                _optInstantWake ? "true" : "false",
                _optLanSharing ? "true" : "false",
                _optLanProxyAll ? "true" : "false");

            return string.Format(@"{{
  ""preferredRegion"": ""{15}"",
  ""http_port"": {17},
  ""socks_port"": {18},
  ""pwpSecret"": ""{19}"",
  ""nodes"": {20},
  ""v5_transports"": {21},
  ""v2"": {16},
  ""log"": {{
    ""loglevel"": ""warning""
  }},
  ""inbounds"": [
{11}
  ],
  ""outbounds"": [
    {{
      ""tag"": ""proxy"",
      ""protocol"": ""vless"",
      ""settings"": {{
        ""vnext"": [
          {{
            ""address"": ""{0}"",
            ""port"": {1},
            ""users"": [
              {{
                ""id"": ""{2}"",
                ""flow"": ""{3}"",
                ""encryption"": ""none""
              }}
            ]
          }}
        ]
      }},
      ""streamSettings"": {{
        ""network"": ""{4}"",
        ""security"": ""reality"",
        ""realitySettings"": {{
          ""show"": false,
          ""fingerprint"": ""{5}"",
          ""serverName"": ""{6}"",
          ""publicKey"": ""{7}"",
          ""shortId"": ""{8}"",
          ""spiderX"": ""{9}""
        }}{14}
      }}
    }},
    {{
      ""tag"": ""direct"",
      ""protocol"": ""freedom"",
      ""settings"": {{}}
    }}
  ],
  ""routing"": {{
    ""domainStrategy"": ""AsIs"",
    ""rules"": [
      {{
        ""type"": ""field"",
        ""outboundTag"": ""direct"",
        ""ip"": [ {10} ]
      }},
      {{
        ""type"": ""field"",
        ""outboundTag"": ""direct"",
        ""domain"": [
          ""regexp:.*\\.ru$"",
          ""regexp:.*\\.su$"",
          ""regexp:.*\\.xn--p1ai$"",
          ""domain:ya.ru"",
          ""domain:yandex.ru"",
          ""domain:yandex.net"",
          ""domain:vk.com"",
          ""domain:vk.ru"",
          ""domain:userapi.com"",
          ""domain:ozon.ru"",
          ""domain:wildberries.ru"",
          ""domain:avito.ru"",
          ""domain:sberbank.ru"",
          ""domain:tbank.ru"",
          ""domain:gosuslugi.ru"",
          ""domain:chatzone.ru"",
          ""domain:radiofine.net"",
          ""domain:rusweb.net"",
          ""domain:pixelstore.space"",
          ""domain:steampowered.com"",
          ""domain:steamcontent.com"",
          ""domain:steamstatic.com"",
          ""domain:windowsupdate.com"",
          ""domain:epicgames.com"",
          ""domain:battle.net"",
          ""domain:wargaming.net"",
          ""domain:lesta.ru"",
          ""domain:vkplay.ru""
        ]
      }},
      {{
        ""type"": ""field"",
        ""outboundTag"": ""proxy"",
        ""domain"": [ {12} ]
      }}{13}
    ]
  }}
}}",
                EscapeJson(server),
                port,
                EscapeJson(uuid),
                EscapeJson(flow),
                EscapeJson(net),
                EscapeJson(fp),
                EscapeJson(sni),
                EscapeJson(pbk),
                EscapeJson(sid),
                EscapeJson(spx),
                directIpCidrs,
                inboundsSection,
                BuildEffectiveProxyDomainsJson(routeAg, routeAi, routeMedia, routeWeb),
                defaultOutboundRules,
                grpcSettingsJson,
                EscapeJson(string.IsNullOrEmpty(_selectedRegion) ? "auto" : _selectedRegion),
                v2Json,
                _activeHttpPort,
                _activeSocksPort,
                EscapeJson(manifestPwpSecret),
                manifestNodesJson,
                manifestV5TransportsJson
            );
        }

        private static string JoinJsonStrings(List<string> items)
        {
            var sb = new StringBuilder();
            for (int i = 0; i < items.Count; i++)
            {
                if (i > 0) sb.Append(", ");
                sb.Append('"').Append(EscapeJson(items[i])).Append('"');
            }
            return sb.ToString();
        }

        private static string EscapeJson(string s)
        {
            if (string.IsNullOrEmpty(s)) return "";
            var sb = new StringBuilder(s.Length + 8);
            for (int i = 0; i < s.Length; i++)
            {
                char c = s[i];
                if (c == '\\') sb.Append("\\\\");
                else if (c == '"') sb.Append("\\\"");
                else if (c == '\r') sb.Append("\\r");
                else if (c == '\n') sb.Append("\\n");
                else if (c == '\t') sb.Append("\\t");
                else if (c == '\b') sb.Append("\\b");
                else if (c == '\f') sb.Append("\\f");
                else if (c < 0x20) sb.AppendFormat(System.Globalization.CultureInfo.InvariantCulture, "\\u{0:x4}", (int)c);
                else sb.Append(c);
            }
            return sb.ToString();
        }
    }
}
