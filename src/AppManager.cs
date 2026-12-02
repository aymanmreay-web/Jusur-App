// Jusur — the orchestrator: owns the engine, monitor, tunnel checker, hook
// manager, firewall and the guard loop, and exposes one locked view for the
// UI. Fail-closed throughout: any doubt cuts the app, never lets it roam.
using System;
using System.Collections.Generic;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Threading;

namespace Jusur
{
    public enum StepState { Unknown, Working, Ok, Fault, Off }

    public sealed class PipelineStep
    {
        public string Key;
        public string Title;
        public StepState State = StepState.Unknown;
        public string Text = "—";
    }

    public enum AppStateKind { NotInstalled, Stopped, Starting, RunningUnverified, RunningVerified, OpenOutside, BackgroundRemnant }

    public sealed class AppRuntime
    {
        public string Which;
        public WaPackage Package;
        public AppStateKind State = AppStateKind.NotInstalled;
        public int RootPid;
        public bool LaunchedByJusur;
        public DateTime LaunchUtc;
        public bool ConnSeen;
        public int HookedCount;
        public int OutsideRootPid;
        public Dictionary<int, int> HookFailCounts = new Dictionary<int, int>();
        public HashSet<int> HookFailReported = new HashSet<int>();
        public HashSet<int> HookAttempted = new HashSet<int>();   // pids with a recorded injection attempt (1.0.9)
    }

    public sealed class AppView
    {
        public AppStateKind State;
        public string StateText = "";
        public bool Installed;
        public string Version = "";
        public int HookedCount;
        public bool LaunchedByJusur;
    }

    public sealed class ManagerView
    {
        public PipelineStep[] Steps;
        public AppView Beta;
        public AppView Normal;
        public string WifiText = "—";
        public string EngineText = "—";
        public string OutgoingText = "—";
        public string GuardText = "—";
        public string DnsText = "—";
        public ChromeView Chrome;
        public string TunnelText = "—";
        public string HookText = "—";
        public DateTime LastTunnelUtc = DateTime.MinValue;
        public TunnelResult LastTunnel;
        public TunnelResult LastDirectExit;
        public long TodayConnections;
        public long TodayBytes;
        public int ActiveConnections;
        public TodaySummary Summary;
    }

    public sealed class AppManager : IDisposable
    {
        public JusurConfig Config { get; private set; }
        public EventStore Events { get; private set; }
        public ProxyEngine Engine { get; private set; }
        public HookManager Hooks { get; private set; }
        public FirewallLock Firewall { get; private set; }
        public ChromeLauncher Chrome { get; private set; }

        private readonly NetworkMonitor _monitor;
        private readonly TunnelChecker _tunnel;
        private readonly AppRuntime _beta = new AppRuntime { Which = "beta" };
        private readonly AppRuntime _normal = new AppRuntime { Which = "normal" };
        private readonly PipelineStep[] _steps;
        private readonly object _lock = new object();
        private Thread _guardThread;
        private Thread _tunnelThread;
        private volatile bool _disposed;
        private volatile bool _forceTunnelCheck = true;
        private bool _engineDeadReported;
        private bool _dnsNoServersReported;
        private readonly object _applyLock = new object();
        private string _engineSig = "";
        private DateTime _lastEngineRestartUtc = DateTime.MinValue;
        private bool _pendingEngineRestart;
        private Timer _restartTimer;
        private int _guardTickCount;
        private TunnelResult _lastTunnel;
        private TunnelResult _lastDirectExit;
        private string _lastTunnelState = "";   // ok | bad-country | rate-limited | error
        private int _consecutiveRateLimited;    // drives the checker backoff

        public AppManager(JusurConfig cfg, EventStore events, string appDir)
        {
            Config = cfg;
            Events = events;
            Engine = new ProxyEngine(cfg, cfg.DataDir);
            Hooks = new HookManager(cfg, cfg.DataDir, appDir);
            Firewall = new FirewallLock(cfg);
            Chrome = new ChromeLauncher(cfg, Hooks, events);
            _monitor = new NetworkMonitor(cfg);
            _tunnel = new TunnelChecker(cfg, Engine.Dns);
            _steps = new PipelineStep[]
            {
                new PipelineStep { Key = "net",    Title = "١ الشبكة" },
                new PipelineStep { Key = "engine", Title = "٢ محرك جسور" },
                new PipelineStep { Key = "tunnel", Title = "٣ النفق" },
                new PipelineStep { Key = "lock",   Title = "٤ جدار الحماية" },
                new PipelineStep { Key = "hook",   Title = "٥ محوّل جسور" }
            };
            Engine.OnEvent = delegate (string type, string detail)
            {
                if (type == "proxy_auth_failed")
                    Events.Add("proxy_auth_failed", "warn", "", detail);
            };
        }

        public NetworkState Net { get { return _monitor.Current; } }

        public void Start()
        {
            ApplyNetworkToEngine(_monitor.Current);
            bool ok = Engine.Start();
            if (ok)
            {
                lock (_applyLock)
                {
                    _engineSig = CurrentEngineSignature();
                    _lastEngineRestartUtc = DateTime.UtcNow;
                }
            }
            Events.Add(ok ? "engine_started" : "engine_failed", ok ? "ok" : "error", "",
                ok ? ("SOCKS " + Config.SocksPort + " / HTTP " + Config.HttpPort) : Engine.LastError);
            Events.Add("network_selected", "info", "", DescribeNetwork(_monitor.Current));
            if (Config.LockEnabled)
            {
                string err;
                if (!Firewall.ApplyProxyInboundBlock(out err))
                    Events.Add("lock_failed", "warn", "", err);
            }
            RefreshPackages();
            // Detection must be SAYABLE (owner, 2026-12-02: «واتس العادي
            // غير ظاهر او غير موجود»): one explicit event per app at
            // every startup — found (path + version) or not found.
            LogDetection("beta");
            LogDetection("normal");
            _monitor.Changed += OnNetworkChanged;
            _monitor.Start();
            _guardThread = new Thread(GuardLoop) { IsBackground = true, Name = "JusurGuard" };
            _guardThread.Start();
            _tunnelThread = new Thread(TunnelLoop) { IsBackground = true, Name = "JusurTunnel" };
            _tunnelThread.Start();
        }

        private void ApplyNetworkToEngine(NetworkState net)
        {
            IPAddress wifi;
            if (!string.IsNullOrEmpty(net.WifiIp) && IPAddress.TryParse(net.WifiIp, out wifi))
            {
                Engine.OutgoingIp = wifi;
                Engine.Dns.BindAddress = wifi;
            }
            else
            {
                Engine.OutgoingIp = IPAddress.Any;
                Engine.Dns.BindAddress = IPAddress.Any;
            }
            Engine.Dns.Servers = new List<IPAddress>(net.DnsServers);
            if (Engine.Dns.Servers.Count == 0)
            {
                // Never a silent starvation again: say it once per entry
                // into the zero-servers state, with the adapter blamed.
                if (!_dnsNoServersReported)
                {
                    _dnsNoServersReported = true;
                    Events.Add("dns_no_servers", "warn", "",
                        "adapter=" + net.AdapterName + " ip=" + net.WifiIp + " gateway=" + net.Gateway);
                }
            }
            else _dnsNoServersReported = false;
            IPAddress hs;
            IPAddress newHs = (!string.IsNullOrEmpty(net.HotspotIp) && IPAddress.TryParse(net.HotspotIp, out hs)) ? hs : null;
            bool hotspotChanged = (Engine.HotspotIp == null) != (newHs == null)
                || (Engine.HotspotIp != null && newHs != null && !Engine.HotspotIp.Equals(newHs));
            Engine.HotspotIp = newHs;
            if (hotspotChanged) Engine.RefreshListeners();
        }

        private List<IPAddress> AllowedTargets()
        {
            List<IPAddress> list = new List<IPAddress> { IPAddress.Loopback };
            if (Engine.HotspotIp != null) list.Add(Engine.HotspotIp);
            return list;
        }

        // One-line diagnosis of the current network selection, written to
        // the event log at start and on every change — the next screenshot
        // of the events list then explains itself.
        private static string DescribeNetwork(NetworkState net)
        {
            StringBuilder sb = new StringBuilder();
            sb.Append("uplink=").Append(string.IsNullOrEmpty(net.AdapterName) ? "(none)" : net.AdapterName);
            sb.Append(" ").Append(string.IsNullOrEmpty(net.WifiIp) ? "-" : net.WifiIp);
            sb.Append("; gateway=").Append(string.IsNullOrEmpty(net.Gateway) ? "-" : net.Gateway);
            sb.Append("; dns=");
            if (net.DnsServers.Count == 0) sb.Append("(none)");
            else
            {
                for (int i = 0; i < net.DnsServers.Count; i++)
                {
                    if (i > 0) sb.Append(",");
                    sb.Append(net.DnsServers[i].ToString());
                }
            }
            if (net.DnsFromGateway) sb.Append(" (gateway fallback)");
            sb.Append("; listen=127.0.0.1");
            if (!string.IsNullOrEmpty(net.HotspotIp)) sb.Append(",").Append(net.HotspotIp);
            return sb.ToString();
        }

        // The effective engine configuration, as one comparable string:
        // ports, listen set, outgoing bind, auth. A settings save that
        // changes none of these must not restart the engine. The password
        // enters as a SHA-256 hash — DPAPI blobs differ per encryption
        // even for the same plaintext, so they cannot be compared.
        public static string BuildEngineSignature(int socksPort, int httpPort, string outgoingIp,
            string hotspotIp, string proxyUser, string passwordPlain)
        {
            string pwHash;
            using (SHA256 sha = SHA256.Create())
            {
                byte[] h = sha.ComputeHash(Encoding.UTF8.GetBytes(passwordPlain ?? ""));
                pwHash = Convert.ToBase64String(h);
            }
            return socksPort + "|" + httpPort + "|" + (outgoingIp ?? "") + "|" + (hotspotIp ?? "")
                + "|" + (proxyUser ?? "") + "|" + pwHash;
        }

        private string CurrentEngineSignature()
        {
            string pw = "";
            try { if (Config.HasProxyPassword) pw = Config.GetProxyPassword(); } catch { }
            return BuildEngineSignature(Config.SocksPort, Config.HttpPort,
                Engine.OutgoingIp != null ? Engine.OutgoingIp.ToString() : "",
                Engine.HotspotIp != null ? Engine.HotspotIp.ToString() : "",
                Config.ProxyUser, pw);
        }

        private void RefreshPackages()
        {
            lock (_lock)
            {
                if (_beta.Package == null) _beta.Package = Packages.Find("beta");
                if (_normal.Package == null) _normal.Package = Packages.Find("normal");
                if (_beta.Package == null) _beta.State = AppStateKind.NotInstalled;
                else if (_beta.State == AppStateKind.NotInstalled) _beta.State = AppStateKind.Stopped;
                if (_normal.Package == null) _normal.State = AppStateKind.NotInstalled;
                else if (_normal.State == AppStateKind.NotInstalled) _normal.State = AppStateKind.Stopped;
            }
        }

        private AppRuntime RuntimeOf(string which) { return which == "beta" ? _beta : _normal; }

        private void LogDetection(string which)
        {
            AppRuntime rt = RuntimeOf(which);
            WaPackage pkg;
            lock (_lock) { pkg = rt.Package; }
            if (pkg != null)
                Events.Add("wa_detected", "ok", which,
                    pkg.InstallLocation + " — الإصدار " + pkg.Version);
            else
                Events.Add("wa_not_detected", "warn", which,
                    "لم يُعثر على الحزمة " + (which == "beta" ? Packages.BetaPackageName : Packages.NormalPackageName)
                    + " في أي مصدر اكتشاف (سجل الحزم / WindowsApps / مستودع الحزم)");
        }

        private void SetStep(string key, StepState state, string text)
        {
            lock (_lock)
            {
                foreach (PipelineStep s in _steps)
                    if (s.Key == key) { s.State = state; s.Text = text; }
            }
        }

        // ---------------- launch / stop ----------------
        // Blocking (up to ~90 s worst case). Call from a worker thread.
        // Returns "" on success, else an Arabic error for the user.
        public string LaunchApp(string which)
        {
            AppRuntime rt = RuntimeOf(which);
            string nm = EventStore.AppNameAr(which);
            WaPackage pkg = Packages.Find(which);
            if (pkg == null)
            {
                Events.Add("wa_launch_failed", "error", which, "غير مثبّت على هذا الجهاز");
                return nm + " غير مثبّت على هذا الجهاز.";
            }
            lock (_lock) { rt.Package = pkg; rt.State = AppStateKind.Starting; }

            // 1 — network
            NetworkState net = _monitor.Current;
            if (string.IsNullOrEmpty(net.WifiIp))
            {
                SetStep("net", StepState.Fault, "لا عنوان واي فاي");
                return FailLaunch(which, "الواي فاي غير متصل. لم يُشغَّل " + nm + ".");
            }
            SetStep("net", StepState.Ok, net.WifiIp);

            // 2 — engine
            if (!Engine.IsRunning)
            {
                SetStep("engine", StepState.Working, "تشغيل...");
                if (!Engine.Start())
                {
                    SetStep("engine", StepState.Fault, "فشل");
                    return FailLaunch(which, "محرك جسور لا يعمل: " + Engine.LastError);
                }
                Events.Add("engine_started", "ok", "", "أُعيد تشغيله عند الطلب");
            }
            SetStep("engine", StepState.Ok, "يعمل");

            // 3 — tunnel (three attempts, as before; a rate limit ends the
            // retries at once — hammering a busy endpoint helps no one)
            SetStep("tunnel", StepState.Working, "فحص...");
            TunnelResult tr = null;
            for (int i = 0; i < 3; i++)
            {
                tr = _tunnel.CheckNow();
                StoreTunnelResult(tr);
                if (tr.Ok || tr.RateLimited) break;
                Thread.Sleep(4000);
            }
            if (tr != null && tr.RateLimited)
            {
                // The response arrived through the tunnel, so the path is
                // proven; only the exit-country confirmation is deferred.
                // Never punish a busy verification service as a bad tunnel.
                SetStep("tunnel", StepState.Working, "ازدحام خدمة التحقق — يُعاد التحقق لاحقاً");
                Events.Add("tunnel_rate_limited", "info", which, tr.Error);
            }
            else if (tr == null || !tr.Ok)
            {
                SetStep("tunnel", StepState.Fault, "فشل");
                return FailLaunch(which, "النفق لا يخرج من " + Config.ExpectedCountry +
                    (tr != null && tr.Error.Length > 0 ? " (" + tr.Error + ")" : "") + ". لم يُشغَّل " + nm + ".");
            }
            else
                SetStep("tunnel", StepState.Ok, "الخروج " + tr.Country + " — " + tr.Ip);

            // 4 — firewall lock
            if (Config.LockEnabled)
            {
                SetStep("lock", StepState.Working, "إنشاء القفل...");
                string err;
                if (!Firewall.ApplyPackageLock(pkg, AllowedTargets(), out err) || !Firewall.VerifyPackageLock(pkg))
                {
                    SetStep("lock", StepState.Fault, "فشل");
                    return FailLaunch(which, "تعذّر إنشاء قفل جدار الحماية: " + err);
                }
                SetStep("lock", StepState.Ok, "مقفل");
                Events.Add("lock_applied", "ok", which, pkg.InstallLocation);
            }
            else SetStep("lock", StepState.Off, "معطّل من الإعدادات");

            // 5 — redirector deployment
            if (Config.HookEnabled)
            {
                SetStep("hook", StepState.Working, "نشر...");
                if (!Hooks.Deploy())
                {
                    SetStep("hook", StepState.Fault, "غير منشور");
                    return FailLaunch(which, "فشل نشر محوّل جسور: " + Hooks.LastError);
                }
                SetStep("hook", StepState.Ok, "منشور");
                Events.Add("hook_deployed", "ok", which, Hooks.HookDir);
                if (Hooks.LastAclError.Length > 0)
                    Events.Add("hook_acl_failed", "warn", which, Hooks.LastAclError);
            }
            else SetStep("hook", StepState.Off, "معطّل من الإعدادات");

            // Stop any existing instance of this package first.
            StopPackageProcesses(pkg, ProcessTree.Snapshot());
            Thread.Sleep(1200);

            // Activate (brokered) then discover the real root by path.
            string actError;
            AppActivator.Activate(pkg.AppUserModelId, out actError);
            DateTime deadline = DateTime.UtcNow.AddSeconds(75);
            int rootPid = 0;
            while (DateTime.UtcNow < deadline)
            {
                List<ProcInfo> snap = ProcessTree.Snapshot();
                DateTime newest = DateTime.MinValue;
                foreach (ProcInfo p in snap)
                {
                    if (!Packages.IsRootProcess(pkg, p)) continue;
                    DateTime st = DateTime.MinValue;
                    try { st = System.Diagnostics.Process.GetProcessById(p.Pid).StartTime.ToUniversalTime(); } catch { }
                    if (st >= newest) { newest = st; rootPid = p.Pid; }
                }
                if (rootPid > 0) break;
                Thread.Sleep(500);
            }
            if (rootPid <= 0)
            {
                Events.Add("wa_launch_failed", "error", which, "لم يظهر جذر التطبيق" + (actError.Length > 0 ? " — " + actError : ""));
                lock (_lock) { rt.State = AppStateKind.Stopped; }
                return nm + " لم يبدأ. راجع سجل الأحداث.";
            }
            lock (_lock)
            {
                rt.RootPid = rootPid;
                rt.LaunchedByJusur = true;
                rt.LaunchUtc = DateTime.UtcNow;
                rt.ConnSeen = false;
                rt.HookedCount = 0;
                rt.HookFailCounts.Clear();
                rt.HookFailReported.Clear();
                rt.HookAttempted.Clear();
                rt.State = AppStateKind.RunningUnverified;
            }
            Events.Add("wa_started", "ok", which, "root=" + rootPid);
            return "";
        }

        // ---------------- Chrome launcher ----------------
        // Blocking like LaunchApp (engine start can take seconds with
        // the bind retry). Call from a worker thread. Returns "" on
        // success, else an Arabic error for the user.
        public string LaunchChrome()
        {
            if (string.IsNullOrEmpty(Config.ChromeProfileDir))
                return "اختر بروفايل كروم أولاً.";
            if (!Engine.IsRunning)
            {
                if (!Engine.Start())
                {
                    Events.Add("chrome_launch_failed", "error", "", "المحرك لا يعمل: " + Engine.LastError);
                    return "محرك جسور لا يعمل: " + Engine.LastError;
                }
                Events.Add("engine_started", "ok", "", "شُغّل عند تشغيل كروم المحمي");
            }
            if (!Hooks.Deployed)
            {
                if (!Hooks.Deploy())
                {
                    Events.Add("chrome_launch_failed", "error", "", "فشل نشر المحوّل: " + Hooks.LastError);
                    return "فشل نشر محوّل جسور: " + Hooks.LastError;
                }
                Events.Add("hook_deployed", "ok", "", Hooks.HookDir);
                if (Hooks.LastAclError.Length > 0)
                    Events.Add("hook_acl_failed", "warn", "", Hooks.LastAclError);
            }
            return Chrome.Launch(Config.ChromeProfileDir);
        }

        public void StopChrome()
        {
            Chrome.Stop();
        }

        public void SetChromeProfile(string dir)
        {
            Config.ChromeProfileDir = dir ?? "";
            try { Config.Save(); } catch { }
        }

        private string FailLaunch(string which, string message)
        {
            Events.Add("wa_launch_failed", "error", which, message);
            lock (_lock) { RuntimeOf(which).State = AppStateKind.Stopped; }
            return message;
        }

        // Stops the package's ENTIRE forest — every root's tree plus
        // every process running from the package folder and every
        // WebView2 tied to it by command line. Killing only the roots
        // left orphaned WebView2 children alive after a cut (the
        // 2026-12-02 report still counted 4 «injected» processes with
        // the app stopped).
        private void StopPackageProcesses(WaPackage pkg, List<ProcInfo> snap)
        {
            HashSet<int> forest = ProcessTree.ForestOf(pkg, snap, 0);
            foreach (ProcInfo p in snap)
            {
                if (Packages.IsRootProcess(pkg, p))
                    foreach (int pid in ProcessTree.TreeOf(p.Pid, snap)) forest.Add(pid);
            }
            ProcessTree.KillForest(forest, 0);
        }

        public void StopApp(string which)
        {
            AppRuntime rt = RuntimeOf(which);
            WaPackage pkg;
            lock (_lock) { pkg = rt.Package; }
            if (pkg == null) pkg = Packages.Find(which);
            List<ProcInfo> snap = ProcessTree.Snapshot();
            if (pkg != null) StopPackageProcesses(pkg, snap);
            lock (_lock)
            {
                rt.LaunchedByJusur = false;
                rt.RootPid = 0;
                rt.ConnSeen = false;
                rt.HookedCount = 0;
                rt.HookFailCounts.Clear();
                rt.HookFailReported.Clear();
                rt.HookAttempted.Clear();
                rt.State = pkg != null ? AppStateKind.Stopped : AppStateKind.NotInstalled;
            }
            Events.Add("wa_stopped", "info", which, "بأمر المستخدم");
        }

        private void CutApp(AppRuntime rt, List<ProcInfo> snap, string eventType, string detail)
        {
            int root = 0;
            WaPackage pkg;
            lock (_lock) { root = rt.RootPid; pkg = rt.Package; }
            // Whole-forest cut from a FRESH snapshot (the caller's
            // snapshot predates the leak classification): root tree +
            // package-folder processes + command-line-tied WebView2,
            // including orphans whose parents already died.
            List<ProcInfo> fresh = ProcessTree.Snapshot();
            if (pkg != null)
            {
                HashSet<int> forest = ProcessTree.ForestOf(pkg, fresh, root);
                if (forest.Count == 0 && root > 0) forest.Add(root);
                ProcessTree.KillForest(forest, root);
            }
            else if (root > 0) ProcessTree.KillTree(root, fresh);
            lock (_lock)
            {
                rt.LaunchedByJusur = false;
                rt.RootPid = 0;
                rt.ConnSeen = false;
                rt.HookedCount = 0;
                rt.HookFailCounts.Clear();
                rt.HookFailReported.Clear();
                rt.HookAttempted.Clear();
                rt.State = AppStateKind.Stopped;
            }
            Events.Add(eventType, "error", rt.Which, detail);
        }

        // After a settings save: restart the engine ONLY when an
        // engine-relevant effective value changed (listen set, outgoing
        // bind, ports, auth) — an identical save restarts nothing (the
        // wizard's check sequence used to restart it six times in 90 s).
        // Bursts of real changes within ~2 s coalesce into one deferred
        // restart. The hook redeploy (cfg carries port + password) and the
        // firewall rebuild are idempotent and still run on every save.
        // Running apps keep their trees; the guard re-verifies them.
        public void ApplyConfigChanges()
        {
            ApplyNetworkToEngine(_monitor.Current);
            bool doRestart = false;
            lock (_applyLock)
            {
                if (CurrentEngineSignature() != _engineSig)
                {
                    double since = (DateTime.UtcNow - _lastEngineRestartUtc).TotalSeconds;
                    if (_lastEngineRestartUtc != DateTime.MinValue && since < 2.0)
                    {
                        _pendingEngineRestart = true;
                        ArmRestartTimerLocked(2.0 - since);
                    }
                    else doRestart = true;
                }
            }
            if (doRestart) RestartEngineNow();
            if (Config.LockEnabled)
            {
                string err;
                Firewall.ApplyProxyInboundBlock(out err);
                RefreshPackages();
                lock (_lock)
                {
                    if (_beta.Package != null) Firewall.ApplyPackageLock(_beta.Package, AllowedTargets(), out err);
                    if (_normal.Package != null) Firewall.ApplyPackageLock(_normal.Package, AllowedTargets(), out err);
                }
            }
            if (Config.HookEnabled) Hooks.Deploy();
            _forceTunnelCheck = true;
        }

        private void ArmRestartTimerLocked(double delaySec)
        {
            if (_restartTimer != null) { _restartTimer.Dispose(); _restartTimer = null; }
            _restartTimer = new Timer(delegate (object _)
            {
                bool fire = false;
                lock (_applyLock)
                {
                    if (_pendingEngineRestart && !_disposed && CurrentEngineSignature() != _engineSig)
                        fire = true;
                    else _pendingEngineRestart = false;
                }
                if (fire) RestartEngineNow();
            }, null, TimeSpan.FromSeconds(Math.Max(0.2, delaySec)), Timeout.InfiniteTimeSpan);
        }

        private void RestartEngineNow()
        {
            Engine.Stop();
            ApplyNetworkToEngine(_monitor.Current);
            bool ok = Engine.Start();
            lock (_applyLock)
            {
                _engineSig = CurrentEngineSignature();
                _lastEngineRestartUtc = DateTime.UtcNow;
                _pendingEngineRestart = false;
            }
            Events.Add(ok ? "engine_started" : "engine_failed", ok ? "ok" : "error", "",
                ok ? "أُعيد تشغيل المحرك بعد تغيير الإعدادات" : Engine.LastError);
        }

        public void SafeExit(bool removeLocks)
        {
            StopApp("beta");
            StopApp("normal");
            if (Chrome.IsRunning) { try { Chrome.Stop(); } catch { } }
            Engine.Stop();
            Events.Add("engine_stopped", "info", "", "إيقاف آمن");
            if (removeLocks)
            {
                Firewall.RemoveAllLocks();
                Events.Add("lock_removed", "info", "", "أُزيلت كل قواعد جسور من جدار الحماية");
            }
            Events.Add("app_safe_exit", "info", "", "");
        }

        // True while either WhatsApp is launched (and possibly hooked)
        // through Jusur. The self-updater refuses to swap binaries in
        // that state.
        public bool AnyLaunchedByJusur()
        {
            lock (_lock) { return _beta.LaunchedByJusur || _normal.LaunchedByJusur; }
        }

        // ---------------- tunnel loop ----------------
        public TunnelResult CheckTunnelNow()
        {
            TunnelResult tr = _tunnel.CheckNow();
            StoreTunnelResult(tr);
            _lastDirectExit = _tunnel.DirectExit();
            return tr;
        }

        // Records a check result and maintains the rate-limit streak that
        // backs the periodic checker off (see TunnelIntervalSec).
        private void StoreTunnelResult(TunnelResult tr)
        {
            lock (_lock)
            {
                _lastTunnel = tr;
                if (tr.RateLimited) _consecutiveRateLimited++;
                else _consecutiveRateLimited = 0;
            }
        }

        // Effective wait between periodic checks: consecutive rate limits
        // double it (2×, then 4×, capped at 4× the configured interval);
        // any definitive result resets it to the configured interval.
        private int TunnelIntervalSec()
        {
            int streak;
            lock (_lock) { streak = _consecutiveRateLimited; }
            int mult = streak >= 2 ? 4 : (streak == 1 ? 2 : 1);
            return Config.TunnelCheckIntervalSec * mult;
        }

        private void TunnelLoop()
        {
            while (!_disposed)
            {
                try
                {
                    bool due = _forceTunnelCheck;
                    lock (_lock)
                    {
                        if (_lastTunnel != null &&
                            (DateTime.UtcNow - _lastTunnel.AtUtc).TotalSeconds >= TunnelIntervalSec())
                            due = true;
                    }
                    if (due && Engine.IsRunning)
                    {
                        _forceTunnelCheck = false;
                        TunnelResult tr = _tunnel.CheckNow();
                        string state = tr.Ok ? "ok" : (tr.RateLimited ? "rate-limited" : (tr.Ip.Length > 0 ? "bad-country" : "error"));
                        StoreTunnelResult(tr);
                        if (state != _lastTunnelState)
                        {
                            if (state == "ok") Events.Add("tunnel_ok", "ok", "", tr.Ip + " — " + tr.Country + " — " + tr.LatencyMs + "ms");
                            else if (state == "bad-country") Events.Add("tunnel_failed", "error", "", tr.Ip + " — " + tr.Country);
                            else if (state == "rate-limited") Events.Add("tunnel_rate_limited", "info", "", tr.Error);
                            else Events.Add("tunnel_check_failed", "warn", "", tr.Error);
                            _lastTunnelState = state;
                        }
                        _lastDirectExit = _tunnel.DirectExit();
                    }
                }
                catch { }
                Thread.Sleep(1000);
            }
        }

        // ---------------- network changes ----------------
        private void OnNetworkChanged(NetworkState oldNet, NetworkState newNet)
        {
            if (string.IsNullOrEmpty(newNet.WifiIp))
                Events.Add("network_lost", "warn", "", "كان " + oldNet.WifiIp);
            else
                Events.Add("network_changed", "info", "", oldNet.WifiIp + " ← " + newNet.WifiIp);
            ApplyNetworkToEngine(newNet);
            Events.Add("network_selected", "info", "", DescribeNetwork(newNet));
            if (Config.LockEnabled)
            {
                RefreshPackages();
                lock (_lock)
                {
                    if (_beta.Package != null) { string e; Firewall.ApplyPackageLock(_beta.Package, AllowedTargets(), out e); }
                    if (_normal.Package != null) { string e; Firewall.ApplyPackageLock(_normal.Package, AllowedTargets(), out e); }
                }
            }
            // Relaunch whatever Jusur had running, on a worker (launch blocks).
            List<string> running = new List<string>();
            lock (_lock)
            {
                if (_beta.LaunchedByJusur) running.Add("beta");
                if (_normal.LaunchedByJusur) running.Add("normal");
            }
            if (running.Count > 0)
            {
                Thread t = new Thread(delegate ()
                {
                    foreach (string which in running)
                    {
                        StopApp(which);
                        LaunchApp(which);
                    }
                }) { IsBackground = true, Name = "JusurRelaunch" };
                t.Start();
            }
            _forceTunnelCheck = true;
        }

        // ---------------- guard ----------------
        private void GuardLoop()
        {
            while (!_disposed)
            {
                try { GuardTick(); }
                catch { }
                Thread.Sleep(FastSweepActive() ? 250 : 2000);
            }
        }

        // 1.0.9: for the first 30 s after an app launch the guard
        // ticks at 250 ms instead of 2 s — WebView2 children spawn
        // (and can connect) inside the old 2 s gap, which is how a
        // process could leak before the sweep ever selected it.
        private bool FastSweepActive()
        {
            lock (_lock)
            {
                DateTime now = DateTime.UtcNow;
                if (_beta.LaunchedByJusur && (now - _beta.LaunchUtc).TotalSeconds < 30) return true;
                if (_normal.LaunchedByJusur && (now - _normal.LaunchUtc).TotalSeconds < 30) return true;
            }
            return false;
        }

        private void GuardTick()
        {
            _guardTickCount++;
            RefreshPackages();
            List<ProcInfo> snap = ProcessTree.Snapshot();
            List<TcpConn> conns = null;
            GuardApp(_beta, snap, ref conns);
            GuardApp(_normal, snap, ref conns);

            // Engine death while apps are up → fail closed.
            if (!Engine.IsRunning)
            {
                bool anyUp;
                lock (_lock) { anyUp = _beta.LaunchedByJusur || _normal.LaunchedByJusur; }
                if (anyUp)
                {
                    if (_beta.LaunchedByJusur) CutApp(_beta, snap, "wa_stopped", "توقف المحرك");
                    if (_normal.LaunchedByJusur) CutApp(_normal, snap, "wa_stopped", "توقف المحرك");
                    if (!_engineDeadReported)
                    {
                        Events.Add("guard_engine_dead", "error", "", "");
                        _engineDeadReported = true;
                    }
                }
            }
            else _engineDeadReported = false;

            // Slow-cadence step refresh (no COM except lock verify every ~30 s).
            NetworkState net = _monitor.Current;
            SetStep("net", string.IsNullOrEmpty(net.WifiIp) ? StepState.Fault : StepState.Ok,
                string.IsNullOrEmpty(net.WifiIp) ? "لا عنوان واي فاي" : net.WifiIp);
            SetStep("engine", Engine.IsRunning ? StepState.Ok : StepState.Fault,
                Engine.IsRunning ? "يعمل" : "متوقف");
            lock (_lock)
            {
                if (_lastTunnel != null)
                {
                    if (_lastTunnel.Ok)
                        SetStep("tunnel", StepState.Ok, "الخروج " + _lastTunnel.Country + " — " + _lastTunnel.Ip);
                    else if (_lastTunnel.RateLimited)
                        // Amber, not red: the tunnel works; only the exit
                        // confirmation is deferred by the busy service.
                        SetStep("tunnel", StepState.Working, _lastTunnel.Error);
                    else
                        SetStep("tunnel", StepState.Fault, "فشل التحقق");
                }
            }
            if (Config.HookEnabled)
                SetStep("hook", Hooks.Deployed ? StepState.Ok : StepState.Unknown, Hooks.Deployed ? "منشور" : "غير منشور");
            if (_guardTickCount % 15 == 0 && Config.LockEnabled)
            {
                bool anyLock = false;
                lock (_lock)
                {
                    if (_beta.Package != null && Firewall.VerifyPackageLock(_beta.Package)) anyLock = true;
                    if (_normal.Package != null && Firewall.VerifyPackageLock(_normal.Package)) anyLock = true;
                }
                SetStep("lock", anyLock ? StepState.Ok : StepState.Unknown, anyLock ? "مقفل" : "—");
            }
        }

        private void GuardApp(AppRuntime rt, List<ProcInfo> snap, ref List<TcpConn> conns)
        {
            WaPackage pkg;
            bool launched;
            int rootPid;
            lock (_lock) { pkg = rt.Package; launched = rt.LaunchedByJusur; rootPid = rt.RootPid; }
            if (pkg == null) return;

            if (launched && rootPid > 0)
            {
                bool alive = false;
                foreach (ProcInfo p in snap) if (p.Pid == rootPid) { alive = true; break; }
                if (!alive)
                {
                    // The root exited: its WebView2 children may live on
                    // as orphans — kill the whole forest so nothing of
                    // the app survives the session it belonged to.
                    HashSet<int> orphans = ProcessTree.ForestOf(pkg, snap, rootPid);
                    orphans.Remove(rootPid);
                    if (orphans.Count > 0) ProcessTree.KillForest(orphans, 0);
                    lock (_lock)
                    {
                        rt.LaunchedByJusur = false; rt.RootPid = 0; rt.ConnSeen = false;
                        rt.HookedCount = 0;
                        rt.HookFailCounts.Clear();
                        rt.HookFailReported.Clear();
                        rt.HookAttempted.Clear();
                        rt.State = AppStateKind.Stopped;
                    }
                    Events.Add("wa_stopped", "info", rt.Which, "خرج التطبيق من تلقائه");
                    return;
                }
                // The app's forest, not just the root's parent chain:
                // WebView2 children spawned through brokers/reparented
                // escaped the old sweep entirely (owner report: a pid
                // leaked with NO injection attempt and NO warning).
                HashSet<int> tree = ProcessTree.ForestOf(pkg, snap, rootPid);

                // Injection sweep.
                if (Config.HookEnabled && Hooks.Deployed)
                {
                    HookSweepResult res = Hooks.Sweep(tree);
                    Dictionary<int, string> imageOf = new Dictionary<int, string>();
                    foreach (ProcInfo p in snap) imageOf[p.Pid] = p.ExeName;
                    lock (_lock)
                    {
                        rt.HookedCount = res.HookedNow;
                        foreach (int pid in res.NewlyHooked)
                        {
                            if (rt.HookFailReported.Contains(pid))
                            {
                                rt.HookFailReported.Remove(pid);
                                Events.Add("wa_hook_injected", "ok", rt.Which, "pid " + pid);
                            }
                        }
                        foreach (int pid in res.Attempts)
                        {
                            // 1.0.9: every candidate the sweep selects
                            // gets an ATTEMPT event, once per pid per
                            // session — a forest process must never
                            // reach the leak detector with nothing on
                            // record (pid 7608 did, in the 1.0.7 report).
                            if (!rt.HookAttempted.Contains(pid))
                            {
                                rt.HookAttempted.Add(pid);
                                string img;
                                if (!imageOf.TryGetValue(pid, out img)) img = "?";
                                Events.Add("wa_hook_attempt", "info", rt.Which, "pid " + pid + " (" + img + ") | "
                                    + ProcessTree.Describe(pid, snap));
                            }
                        }
                        foreach (KeyValuePair<int, string> kv in res.Failures)
                        {
                            int n;
                            rt.HookFailCounts.TryGetValue(kv.Key, out n);
                            rt.HookFailCounts[kv.Key] = n + 1;
                            // FIRST failure reports immediately. The old
                            // "3 failed sweeps" gate let a process spawn,
                            // connect directly and be cut before its
                            // warning ever fired (launch 1, 2026-12-02).
                            if (!rt.HookFailReported.Contains(kv.Key))
                            {
                                rt.HookFailReported.Add(kv.Key);
                                string img;
                                if (!imageOf.TryGetValue(kv.Key, out img)) img = "?";
                                string detail = "pid " + kv.Key + " (" + img + ") — " + kv.Value;
                                detail += " | " + ProcessTree.Describe(kv.Key, snap);
                                string tail = Hooks.HookLogTail(kv.Key);
                                if (tail.Length > 0) detail += " | hook log: " + tail;
                                Events.Add("wa_hook_failed", "warn", rt.Which, detail);
                            }
                        }
                        List<int> stale = new List<int>();
                        foreach (int pid in rt.HookFailCounts.Keys) if (!tree.Contains(pid)) stale.Add(pid);
                        foreach (int pid in stale) { rt.HookFailCounts.Remove(pid); rt.HookFailReported.Remove(pid); }
                    }
                }

                // Connection classification.
                if (conns == null) conns = ProcessTree.GetTcpConnections();
                bool proxied = false;
                TcpConn leak = null;
                foreach (TcpConn c in conns)
                {
                    if (c.State != NativeMethods.MIB_TCP_STATE_ESTABLISHED) continue;
                    if (!tree.Contains(c.Pid)) continue;
                    if (IsProxyEndpoint(c.RemoteAddress, c.RemotePort)) { proxied = true; continue; }
                    if (IsLocalAddress(c.RemoteAddress)) continue;
                    if (c.RemotePort == 0) continue;
                    leak = c;
                    break;
                }
                bool connSeen;
                lock (_lock) { connSeen = rt.ConnSeen; }
                if (proxied && !connSeen)
                {
                    lock (_lock) { rt.ConnSeen = true; rt.State = AppStateKind.RunningVerified; }
                    Events.Add("wa_tunnel_connected", "ok", rt.Which, "");
                }
                if (leak != null)
                {
                    // 1.0.9: a forest pid caught talking directly with
                    // NO recorded injection attempt gets its attempt
                    // right now, before the cut completes — the record
                    // must show whether the hook was ever tried on the
                    // exact process that leaked (pid 7608 in the 1.0.7
                    // report had none). Fail-closed is unchanged: the
                    // cut below happens either way.
                    bool attempted;
                    lock (_lock) { attempted = rt.HookAttempted.Contains(leak.Pid); }
                    if (!attempted && Config.HookEnabled && Hooks.Deployed)
                    {
                        lock (_lock) { rt.HookAttempted.Add(leak.Pid); }
                        Events.Add("wa_hook_attempt", "info", rt.Which, "pid " + leak.Pid + " (leak-triggered) | "
                            + ProcessTree.Describe(leak.Pid, snap));
                        string fail = Hooks.InjectOne(leak.Pid);
                        if (fail.Length == 0)
                        {
                            Events.Add("wa_hook_injected", "ok", rt.Which, "pid " + leak.Pid + " (leak-triggered)");
                        }
                        else
                        {
                            lock (_lock) { rt.HookFailReported.Add(leak.Pid); }
                            string fdetail = "pid " + leak.Pid + " — " + fail + " | " + ProcessTree.Describe(leak.Pid, snap);
                            string ftail = Hooks.HookLogTail(leak.Pid);
                            if (ftail.Length > 0) fdetail += " | hook log: " + ftail;
                            Events.Add("wa_hook_failed", "warn", rt.Which, fdetail);
                        }
                    }
                    Events.Add("leak_detected", "error", rt.Which, leak.RemoteAddress + ":" + leak.RemotePort + " (pid " + leak.Pid + ") — "
                        + ProcessTree.Describe(leak.Pid, snap));
                    CutApp(rt, snap, "wa_cut_leak", leak.RemoteAddress + ":" + leak.RemotePort);
                    return;
                }
                if (!connSeen && Config.GuardCutOnUnverified)
                {
                    DateTime launchUtc;
                    lock (_lock) { launchUtc = rt.LaunchUtc; }
                    if ((DateTime.UtcNow - launchUtc).TotalSeconds >= Config.GuardGraceSec)
                    {
                        CutApp(rt, snap, "wa_cut_unverified", "انتهت مهلة " + Config.GuardGraceSec + " ثانية دون اتصال عبر النفق");
                        return;
                    }
                }
                lock (_lock)
                {
                    if (rt.LaunchedByJusur)
                        rt.State = rt.ConnSeen ? AppStateKind.RunningVerified : AppStateKind.RunningUnverified;
                }
                return;
            }

            // Not launched by Jusur: classify presence honestly.
            ProcInfo outsideRoot = null;
            foreach (ProcInfo p in snap)
            {
                if (Packages.IsRootProcess(pkg, p)) { outsideRoot = p; break; }
            }
            lock (_lock)
            {
                if (outsideRoot == null)
                {
                    rt.State = AppStateKind.Stopped;
                    rt.OutsideRootPid = 0;
                }
                else if (ProcessTree.HasRealWindow(outsideRoot.Pid))
                {
                    rt.State = AppStateKind.OpenOutside;
                    if (rt.OutsideRootPid != outsideRoot.Pid)
                    {
                        rt.OutsideRootPid = outsideRoot.Pid;
                        Events.Add("wa_open_outside", "warn", rt.Which, "pid " + outsideRoot.Pid);
                    }
                }
                else
                {
                    rt.State = AppStateKind.BackgroundRemnant;
                }
            }
        }

        private bool IsProxyEndpoint(IPAddress addr, int port)
        {
            if (port != Config.SocksPort && port != Config.HttpPort) return false;
            if (IPAddress.IsLoopback(addr)) return true;
            if (Engine.HotspotIp != null && addr.Equals(Engine.HotspotIp)) return true;
            return false;
        }

        private bool IsLocalAddress(IPAddress addr)
        {
            if (IPAddress.IsLoopback(addr)) return true;
            if (addr.Equals(IPAddress.Any) || addr.Equals(IPAddress.IPv6Any)) return true;
            NetworkState net = _monitor.Current;
            if (!string.IsNullOrEmpty(net.WifiIp) && addr.ToString() == net.WifiIp) return true;
            if (!string.IsNullOrEmpty(net.HotspotIp) && addr.ToString() == net.HotspotIp) return true;
            return false;
        }

        // ---------------- UI view ----------------
        public ManagerView GetView()
        {
            ManagerView v = new ManagerView();
            lock (_lock)
            {
                v.Steps = _steps;
                v.Beta = ViewOf(_beta);
                v.Normal = ViewOf(_normal);
                v.LastTunnel = _lastTunnel;
                v.LastDirectExit = _lastDirectExit;
                if (_lastTunnel != null) v.LastTunnelUtc = _lastTunnel.AtUtc;
                v.HookText = Hooks.Deployed ? ("منشور — عمليات محقونة الآن: " + (_beta.HookedCount + _normal.HookedCount)) : "غير منشور";
            }
            NetworkState net = _monitor.Current;
            v.WifiText = string.IsNullOrEmpty(net.WifiIp) ? "غير متصل" : (net.AdapterName + " — " + net.WifiIp);
            v.EngineText = Engine.IsRunning
                ? ("يعمل — SOCKS " + Config.SocksPort + " · HTTP " + Config.HttpPort + " · اتصالات نشطة " + Engine.ActiveConnections)
                : "متوقف" + (Engine.LastError.Length > 0 ? " — " + Engine.LastError : "");
            v.OutgoingText = Engine.OutgoingIp != null && !Engine.OutgoingIp.Equals(IPAddress.Any)
                ? Engine.OutgoingIp.ToString() : "غير مربوط بعد";
            if (net.DnsServers.Count == 0) v.DnsText = "لا خوادم معروفة";
            else
            {
                List<string> dns = new List<string>();
                foreach (IPAddress a in net.DnsServers) dns.Add(a.ToString());
                v.DnsText = string.Join("، ", dns.ToArray()) + (net.DnsFromGateway ? " (من البوابة)" : "");
            }
            bool anyRunning;
            lock (_lock) { anyRunning = _beta.LaunchedByJusur || _normal.LaunchedByJusur; }
            v.GuardText = anyRunning ? "يعمل — يراقب الشجرة ويحقن ويكشف التسرب" : "يعمل — لا تطبيقات قيد التشغيل";
            v.TunnelText = v.LastTunnel == null ? "لم يجرَ أول تحقق بعد"
                : v.LastTunnel.Ok ? ("ناجح — " + v.LastTunnel.Ip + " (" + v.LastTunnel.Country + ")")
                : v.LastTunnel.RateLimited ? ("يعمل — التحقق من الخروج مؤجّل: " + v.LastTunnel.Error)
                : ("فشل — " + v.LastTunnel.Error);
            v.TodayConnections = Engine.TodayConnections;
            v.TodayBytes = Engine.TodayBytes;
            v.ActiveConnections = Engine.ActiveConnections;
            v.Summary = Events.GetTodaySummary();
            try { v.Chrome = Chrome.GetView(Config.ChromeProfileDir); }
            catch { v.Chrome = new ChromeView { StateText = "—" }; }
            return v;
        }

        private AppView ViewOf(AppRuntime rt)
        {
            AppView v = new AppView();
            v.State = rt.State;
            v.Installed = rt.Package != null;
            v.Version = rt.Package != null ? rt.Package.Version : "";
            v.HookedCount = rt.HookedCount;
            v.LaunchedByJusur = rt.LaunchedByJusur;
            switch (rt.State)
            {
                case AppStateKind.NotInstalled: v.StateText = "غير مثبّت"; break;
                case AppStateKind.Stopped: v.StateText = "متوقف"; break;
                case AppStateKind.Starting: v.StateText = "جارٍ التشغيل..."; break;
                case AppStateKind.RunningUnverified: v.StateText = "يعمل — قيد التحقق من النفق"; break;
                case AppStateKind.RunningVerified: v.StateText = "يعمل — متصل عبر النفق"; break;
                case AppStateKind.OpenOutside: v.StateText = "مفتوح خارج جسور (محجوب بالجدار)"; break;
                case AppStateKind.BackgroundRemnant: v.StateText = "يعمل في الخلفية بلا نافذة — ليس مفتوحاً من المستخدم"; break;
                default: v.StateText = "—"; break;
            }
            return v;
        }

        public void Dispose()
        {
            _disposed = true;
            if (_restartTimer != null) { try { _restartTimer.Dispose(); } catch { } _restartTimer = null; }
            try { _monitor.Dispose(); } catch { }
            try { Engine.Dispose(); } catch { }
        }
    }
}
