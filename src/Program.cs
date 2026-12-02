// Jusur — entry point. One executable: tray + dashboard + engine + guard.
// Administrator is mandatory (manifest requireAdministrator + a runtime
// relaunch gate). Modes: (none) the app · --selftest · --remove-locks.
using System;
using System.Collections.Generic;
using System.Drawing;
using System.IO;
using System.Net;
using System.Security.Principal;
using System.Text;
using System.Threading;
using System.Windows.Forms;

namespace Jusur
{
    public enum TrayState { Ok, Wait, Fault }

    public sealed class TrayContext : ApplicationContext
    {
        private readonly AppManager _manager;
        private readonly JusurConfig _cfg;
        private readonly NotifyIcon _icon;
        private readonly MainForm _form;
        private Icon _icoOk, _icoWait, _icoFault;
        public bool ExitRequested { get; private set; }

        public TrayContext(AppManager manager, JusurConfig cfg, EventStore events)
        {
            _manager = manager;
            _cfg = cfg;
            LoadIcons();
            _icon = new NotifyIcon();
            _icon.Icon = _icoWait;
            _icon.Text = "جسور — جارِ التحقق";
            _icon.Visible = true;

            ContextMenuStrip menu = new ContextMenuStrip();
            ToolStripMenuItem show = new ToolStripMenuItem("إظهار جسور");
            show.Click += delegate { ShowForm(); };
            menu.Items.Add(show);
            ToolStripMenuItem check = new ToolStripMenuItem("تحقق الآن");
            check.Click += delegate
            {
                Thread t = new Thread(delegate () { try { _manager.CheckTunnelNow(); } catch { } }) { IsBackground = true };
                t.Start();
            };
            menu.Items.Add(check);
            menu.Items.Add(new ToolStripSeparator());
            ToolStripMenuItem safe = new ToolStripMenuItem("إيقاف آمن...");
            safe.Click += delegate
            {
                using (SafeExitForm f = new SafeExitForm())
                {
                    f.ShowDialog();
                    if (f.Confirmed) ExitApplication(f.RemoveLocks);
                }
            };
            menu.Items.Add(safe);
            ToolStripMenuItem exit = new ToolStripMenuItem("خروج نهائي");
            exit.Click += delegate { ExitApplication(false); };
            menu.Items.Add(exit);
            _icon.ContextMenuStrip = menu;
            _icon.DoubleClick += delegate { ShowForm(); };

            _form = new MainForm(manager, cfg, events, this);
            _form.Shown += delegate
            {
                if (!_cfg.FirstRunCompleted)
                {
                    using (WizardForm w = new WizardForm(_cfg, _manager))
                        w.ShowDialog(_form);
                }
            };
            _form.Show();
        }

        private void LoadIcons()
        {
            string dir = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "assets", "icons");
            _icoOk = LoadIcon(Path.Combine(dir, "jusur-tray-ok.ico"));
            _icoWait = LoadIcon(Path.Combine(dir, "jusur-tray-wait.ico"));
            _icoFault = LoadIcon(Path.Combine(dir, "jusur-tray-fault.ico"));
            Icon app = LoadIcon(Path.Combine(dir, "jusur-app.ico"));
            if (_icoOk == null) _icoOk = app;
            if (_icoWait == null) _icoWait = app;
            if (_icoFault == null) _icoFault = app;
            if (_icoOk == null) _icoOk = SystemIcons.Application;
            if (_icoWait == null) _icoWait = SystemIcons.Application;
            if (_icoFault == null) _icoFault = SystemIcons.Application;
        }

        private static Icon LoadIcon(string path)
        {
            try { if (File.Exists(path)) return new Icon(path); }
            catch { }
            return null;
        }

        public void SetState(TrayState state)
        {
            if (_icon == null) return;
            try
            {
                if (state == TrayState.Ok) { _icon.Icon = _icoOk; _icon.Text = "جسور — النفق يعمل"; }
                else if (state == TrayState.Fault) { _icon.Icon = _icoFault; _icon.Text = "جسور — تنبيه في النفق"; }
                else { _icon.Icon = _icoWait; _icon.Text = "جسور — جارِ التحقق"; }
            }
            catch { }
        }

        // The --screenshot layout harness renders the dashboard without
        // a message loop; it needs the form this context owns.
        internal MainForm DashboardForm { get { return _form; } }

        public void ShowForm()
        {
            if (_form == null || _form.IsDisposed) return;
            _form.Show();
            _form.WindowState = FormWindowState.Normal;
            _form.Activate();
        }

        public void ExitApplication(bool removeLocks)
        {
            if (ExitRequested) return;
            ExitRequested = true;
            RunExitThread(removeLocks);
        }

        // Exit path for a self-update: first spawn Jusur.exe in
        // --apply-update mode (it waits for THIS process to die, swaps
        // the staged binaries and relaunches), then exit normally.
        public void ExitApplicationForUpdate(string stagingDir)
        {
            if (ExitRequested) return;
            try
            {
                System.Diagnostics.ProcessStartInfo psi = new System.Diagnostics.ProcessStartInfo();
                psi.FileName = Application.ExecutablePath;
                psi.Arguments = "--apply-update \"" + stagingDir + "\" " +
                    System.Diagnostics.Process.GetCurrentProcess().Id;
                psi.UseShellExecute = false;
                psi.CreateNoWindow = true;
                System.Diagnostics.Process.Start(psi);
            }
            catch (Exception ex)
            {
                _manager.Events.Add("update_apply_failed", "error", "", "تعذّر بدء مطبّق التحديث: " + ex.Message);
                return;
            }
            ExitRequested = true;
            RunExitThread(false);
        }

        private void RunExitThread(bool removeLocks)
        {
            Thread t = new Thread(delegate ()
            {
                try { _manager.SafeExit(removeLocks); } catch { }
                try
                {
                    _form.BeginInvoke((Action)delegate
                    {
                        _icon.Visible = false;
                        _form.Close();
                        ExitThread();
                    });
                }
                catch { ExitThread(); }
            }) { IsBackground = true };
            t.Start();
        }
    }

    internal static class Program
    {
        [System.Runtime.InteropServices.DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool AttachConsole(int processId);

        [STAThread]
        private static int Main(string[] args)
        {
            // The very first act of every start: a written trace and a
            // crash net, installed before anything that can fail exists.
            // (1.0.4 — the owner's silent-death report: UAC consent,
            // then nothing, and no Jusur-side trace of why.)
            string dataDir = JusurConfig.DefaultDataDir;
            StartupLog.Line(dataDir, "main.enter", "Jusur " + JusurVersion.Current +
                " args=" + string.Join(" ", args));
            CrashGuard.InstallDomainHandler(dataDir);

            // TLS floor for every HttpWebRequest path in the process
            // (the direct-exit comparison, the updater): legacy .NET
            // Framework defaults negotiate too low for modern endpoints
            // — ipinfo sits behind Cloudflare, TLS >= 1.2 only. The
            // SslStream path sets its protocols explicitly instead
            // (TunnelChecker.FetchViaProxy).
            try { ServicePointManager.SecurityProtocol |= SecurityProtocolType.Tls12 | SecurityProtocolType.Tls13; }
            catch { try { ServicePointManager.SecurityProtocol |= SecurityProtocolType.Tls12; } catch { } }

            if (args.Length >= 1 && args[0] == "--screenshot")
            {
                // Layout harness: renders the dashboard + dialogs to
                // PNGs on THIS machine (real runtime, real DPI) and
                // exits. Runs before the admin gate on purpose — it
                // touches no engine, firewall or network state.
                string folder = args.Length > 1 ? args[1]
                    : Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "screenshots");
                try
                {
                    if (Environment.OSVersion.Platform == PlatformID.Win32NT)
                        AttachConsole(-1);
                }
                catch { }
                Application.EnableVisualStyles();
                Application.SetCompatibleTextRenderingDefault(false);
                return ScreenshotHarness.Run(folder);
            }

            foreach (string a in args)
            {
                if (a == "--selftest")
                {
                    // GUI-subsystem exe: attach to the caller's console so
                    // the selftest output is visible (build script, support).
                    try
                    {
                        if (Environment.OSVersion.Platform == PlatformID.Win32NT)
                            AttachConsole(-1);
                    }
                    catch { }
                    return SelfTest.Run();
                }
                if (a == "--remove-locks")
                {
                    try { new FirewallLock(new JusurConfig()).RemoveAllLocks(); } catch { }
                    return 0;
                }
                if (a == "--apply-update")
                {
                    // Spawned by the app itself just before it exits:
                    // waits for that process, swaps the staged update
                    // binaries in, relaunches and supervises the first
                    // start (rollback to *.bak if it never confirms).
                    string staging = args.Length > 1 ? args[1] : "";
                    int waitPid = 0;
                    if (args.Length > 2) int.TryParse(args[2], out waitPid);
                    if (staging.Length == 0) return 1;
                    return Updater.ApplyUpdate(staging, waitPid);
                }
            }

            // Administrator gate (the manifest already asks; this covers a
            // stripped-manifest start by relaunching elevated).
            bool isAdmin = false;
            try
            {
                WindowsPrincipal p = new WindowsPrincipal(WindowsIdentity.GetCurrent());
                isAdmin = p.IsInRole(WindowsBuiltInRole.Administrator);
            }
            catch { }
            if (!isAdmin)
            {
                try
                {
                    System.Diagnostics.ProcessStartInfo psi = new System.Diagnostics.ProcessStartInfo();
                    psi.FileName = Application.ExecutablePath;
                    psi.Verb = "runas";
                    psi.UseShellExecute = true;
                    System.Diagnostics.Process.Start(psi);
                }
                catch
                {
                    MessageBox.Show("جسور يحتاج صلاحيات المسؤول ليعمل.", "جسور", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                }
                return 0;
            }

            Mutex mutex;
            if (!EnsureSingleInstance(dataDir, out mutex))
                return 0;

            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            try { Application.SetUnhandledExceptionMode(UnhandledExceptionMode.CatchException); } catch { }
            CrashGuard.InstallThreadHandler(dataDir);

            try
            {
                string aclError;
                bool aclOk = AclHelper.SetDataDirAcl(dataDir, out aclError);
                JusurConfig cfg = JusurConfig.Load(dataDir);
                EventStore events = new EventStore(dataDir);
                // If the previous run was the first start after a self-update
                // swap, confirm it now (the swap supervisor is watching for
                // the confirmation flag; the event is the user's receipt).
                Updater.ConfirmPendingUpdate(events, dataDir);
                if (!aclOk) events.Add("acl_failed", "warn", "", aclError);
                if (cfg.LoadNote.Length > 0) events.Add("config_note", "warn", "", cfg.LoadNote);
                events.Add("app_started", "info", "", "");
                if (_takeoverNote.Length > 0)
                    events.Add("startup_took_over", "warn", "", _takeoverNote);
                StartupLog.Line(dataDir, "main.events-ready", "");

                // SeDebugPrivilege (1.0.9): administrators hold it
                // latently; until it is ENABLED, OpenProcess with VM
                // access into AppContainer children (WebView2) is
                // denied with win32 5 and the injector dies at the
                // alloc/thread stages (owner's live 1.0.7 report).
                // Enable it once here — the outcome is an event, and
                // a failure never blocks the start.
                string dbgDetail;
                bool dbgOk = DebugPrivilege.Enable(out dbgDetail);
                StartupLog.Line(dataDir, "debug.privilege", dbgDetail);
                events.Add("debug_privilege", dbgOk ? "ok" : "warn", "", dbgDetail);

                string appDir = AppDomain.CurrentDomain.BaseDirectory;

                // Defender self-exclusion (owner order «اجعله يستثني
                // نفسه»): on a side thread, so a slow system PowerShell
                // can never delay the window; the outcome lands as an
                // event and a startup.log line, and a failure changes
                // nothing about the start.
                EventStore eventsRef = events;
                Thread dexThread = new Thread(delegate ()
                {
                    try
                    {
                        string detail;
                        DefenderExclusion.Result r = DefenderExclusion.Ensure(appDir, dataDir, out detail);
                        StartupLog.Line(dataDir, "defender.exclusion", r + " — " + detail);
                        eventsRef.Add("defender_exclusion",
                            r == DefenderExclusion.Result.Failed ? "warn" : (r == DefenderExclusion.Result.Added ? "ok" : "info"),
                            "", detail);
                    }
                    catch { }
                }) { IsBackground = true };
                dexThread.Start();

                AppManager manager = new AppManager(cfg, events, appDir);
                manager.Start();
                StartupLog.Line(dataDir, "main.manager-started", "");
                TrayContext ctx = new TrayContext(manager, cfg, events);
                StartupLog.Line(dataDir, "main.ui-up", "");
                Application.Run(ctx);
                manager.Dispose();
            }
            catch (Exception ex)
            {
                StartupLog.Crash(dataDir, "main-startup", ex);
                CrashGuard.ShowCrashDialog();
                return 1;
            }
            GC.KeepAlive(mutex);
            return 0;
        }

        private static string _takeoverNote = "";

        // Single-instance slot ("Global\Jusur.App"). Returns true when
        // THIS process owns the slot and may start. Three ways in:
        //  (a) the slot is free — the normal start;
        //  (b) the previous owner died holding it: WaitOne then throws
        //      AbandonedMutexException WHILE granting us ownership.
        //      The 1.0.3 code created the mutex with initiallyOwned and
        //      no guard at all, so that exception escaped Main and the
        //      process died after UAC with no window and no trace;
        //  (c) a sibling Jusur.exe holds it: if it answers through its
        //      window it is genuinely running (a tray-hidden instance
        //      counts — its hidden dashboard still pumps messages) and
        //      we step aside with the classic notice; if it has no
        //      responsive window it is a leftover corpse (an update
        //      swap can leave one behind), so we say so in startup.log,
        //      close it, and take the slot over.
        private static bool EnsureSingleInstance(string dataDir, out Mutex mutex)
        {
            mutex = new Mutex(false, "Global\\Jusur.App");
            bool owned;
            try { owned = mutex.WaitOne(0, false); }
            catch (AbandonedMutexException)
            {
                owned = true;
                StartupLog.Line(dataDir, "mutex.abandoned",
                    "المالك السابق انتهى دون تحرير قفل التشغيل — مُنحنا الملكية");
            }
            catch (Exception ex)
            {
                StartupLog.Crash(dataDir, "mutex-wait", ex);
                owned = false;
            }
            if (owned) return true;

            List<int> sibs = PriorInstanceProbe.FindSiblingPids(Application.ExecutablePath);
            foreach (int pid in sibs)
            {
                if (PriorInstanceProbe.WaitResponsive(pid, 3000))
                {
                    StartupLog.Line(dataDir, "startup.prior-running", "pid " + pid + " يستجيب عبر نافذته");
                    try { MessageBox.Show("جسور يعمل مسبقاً.", "جسور", MessageBoxButtons.OK, MessageBoxIcon.Information); }
                    catch { }
                    return false;
                }
            }
            if (sibs.Count > 0)
            {
                StringBuilder sb = new StringBuilder();
                foreach (int pid in sibs) { if (sb.Length > 0) sb.Append(","); sb.Append(pid); }
                StartupLog.Line(dataDir, "startup.prior-unresponsive",
                    "pids " + sb + " — لا نافذة مستجيبة؛ تُغلق النسخ العالقة ويُستأنف التشغيل");
                foreach (int pid in sibs) PriorInstanceProbe.Kill(pid);
                try { owned = mutex.WaitOne(3000, false); }
                catch (AbandonedMutexException) { owned = true; }
                catch { owned = false; }
                if (owned)
                {
                    _takeoverNote = "أُغلقت نسخة سابقة عالقة بلا نافذة (pids " + sb + ")";
                    StartupLog.Line(dataDir, "startup.took-over", _takeoverNote);
                    return true;
                }
            }
            StartupLog.Line(dataDir, "startup.slot-held", "قفل التشغيل محتجز ولا نسخة مستجيبة معروفة");
            try
            {
                MessageBox.Show("جسور يعمل مسبقاً (نسخة أخرى تحتفظ بقفل التشغيل).",
                    "جسور", MessageBoxButtons.OK, MessageBoxIcon.Information);
            }
            catch { }
            return false;
        }
    }
}
