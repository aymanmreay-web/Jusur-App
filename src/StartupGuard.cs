// Jusur — startup survival kit (1.0.4). Three mechanisms, all born of
// the owner's 2026-12-02 silent-death report (UAC consent → nothing):
//
//  1. StartupLog: the very first thing Main does is append a line to
//     %ProgramData%\Jusur\startup.log, and every startup milestone
//     adds one. A crash dump goes to crash.log. Neither file needs the
//     EventStore, the config, or the UI to exist yet — a death at any
//     point of the chain leaves a written trace with a timestamp.
//  2. CrashGuard: AppDomain + WinForms thread exception handlers that
//     write the full exception to crash.log and show it in a plain
//     dialog. No silent death ever again.
//  3. DefenderExclusion: on elevated startup Jusur makes sure Windows
//     Defender does not scan its own binaries on every launch/update
//     (the owner ordered «اجعله يستثني نفسه»): the install dir and the
//     data dir are added to Defender's ExclusionPath via the OS's own
//     powershell.exe + Add-MpPreference — check first, add only what
//     is missing, log the outcome, and NEVER block startup on it.
//     (This is a call to a Windows system tool for one Defender
//     setting; no part of the product is written in PowerShell.)
//  4. PriorInstanceProbe: the single-instance handoff no longer exits
//     blind. A sibling Jusur process is pinged through its window; a
//     sibling with no responsive window (a leftover from an update
//     swap, stuck before its first paint) is logged by pid and closed
//     so this start can take over — while a healthy sibling (even one
//     hidden in the tray) is left alone and reported as running.
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Text;
using System.Threading;
using System.Windows.Forms;

namespace Jusur
{
    public static class StartupLog
    {
        private static readonly object LockObj = new object();

        public static string StartupPath(string dataDir) { return Path.Combine(dataDir, "startup.log"); }
        public static string CrashPath(string dataDir) { return Path.Combine(dataDir, "crash.log"); }

        public static void Line(string dataDir, string tag, string detail)
        {
            try
            {
                lock (LockObj)
                {
                    Directory.CreateDirectory(dataDir);
                    string line = DateTime.UtcNow.ToString("o") + " [" + tag + "] " + (detail ?? "") + "\r\n";
                    File.AppendAllText(StartupPath(dataDir), line, new UTF8Encoding(false));
                }
            }
            catch { /* the log must never take the product down */ }
        }

        public static void Crash(string dataDir, string where, Exception ex)
        {
            try
            {
                lock (LockObj)
                {
                    Directory.CreateDirectory(dataDir);
                    StringBuilder sb = new StringBuilder();
                    sb.Append("==== ").Append(DateTime.UtcNow.ToString("o")).Append(" — ").Append(where)
                      .Append(" — Jusur ").Append(JusurVersion.Current).Append(" ====\r\n");
                    sb.Append(ex != null ? ex.ToString() : "(no exception object)");
                    sb.Append("\r\n\r\n");
                    File.AppendAllText(CrashPath(dataDir), sb.ToString(), new UTF8Encoding(false));
                }
            }
            catch { }
            Line(dataDir, "crash", where + ": " + (ex != null ? ex.GetType().Name + " — " + ex.Message : ""));
        }
    }

    public static class CrashGuard
    {
        private static string _dataDir = "";
        private static int _dialogShown;

        public static void InstallDomainHandler(string dataDir)
        {
            _dataDir = dataDir;
            try
            {
                AppDomain.CurrentDomain.UnhandledException += delegate (object sender, UnhandledExceptionEventArgs e)
                {
                    Exception ex = e.ExceptionObject as Exception;
                    if (ex == null) ex = new Exception("Non-Exception object: " + e.ExceptionObject);
                    StartupLog.Crash(_dataDir, "appdomain-unhandled (terminating=" + e.IsTerminating + ")", ex);
                    ShowCrashDialog();
                };
            }
            catch { }
        }

        public static void InstallThreadHandler(string dataDir)
        {
            _dataDir = dataDir;
            try
            {
                Application.ThreadException += delegate (object sender, ThreadExceptionEventArgs e)
                {
                    StartupLog.Crash(_dataDir, "ui-thread", e.Exception);
                    ShowCrashDialog();
                };
            }
            catch { }
        }

        // At most one dialog per process: a fault inside a 1 s UI timer
        // must fill crash.log, not stack modal dialogs.
        public static void ShowCrashDialog()
        {
            if (Interlocked.Exchange(ref _dialogShown, 1) != 0) return;
            try
            {
                MessageBox.Show(
                    "واجه جسور خطأ غير متوقع. سُجّلت التفاصيل الكاملة في ملف الأعطال:\r\n" +
                    StartupLog.CrashPath(_dataDir) +
                    "\r\nأعد تشغيل جسور، وإن تكرّر الخطأ أرسل هذا الملف مع ملف startup.log من المجلد نفسه.",
                    "جسور — خطأ غير متوقع", MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
            catch { }
        }
    }

    public static class PriorInstanceProbe
    {
        // Pids of other running processes whose image is the same
        // Jusur.exe path as ours. Exiting/foreign processes are skipped
        // silently — this is a probe, not a verdict.
        public static List<int> FindSiblingPids(string exePath)
        {
            List<int> pids = new List<int>();
            int self = 0;
            try { self = Process.GetCurrentProcess().Id; } catch { }
            Process[] all = null;
            try { all = Process.GetProcessesByName("Jusur"); } catch { }
            if (all == null) return pids;
            foreach (Process p in all)
            {
                try
                {
                    if (p.Id == self) continue;
                    string path = null;
                    try { path = p.MainModule.FileName; } catch { }
                    if (path != null && string.Equals(path, exePath, StringComparison.OrdinalIgnoreCase))
                        pids.Add(p.Id);
                }
                catch { }
                finally { try { p.Dispose(); } catch { } }
            }
            return pids;
        }

        // A sibling is alive-and-well iff it owns a top-level window
        // whose UI thread answers a WM_NULL ping. A tray-hidden healthy
        // instance passes (its hidden dashboard still pumps messages);
        // a process stuck before its first window, or with a dead UI
        // thread, does not.
        public static bool IsResponsive(int pid)
        {
            try
            {
                IntPtr h = ProcessTree.FindAnyTopWindow(pid);
                if (h == IntPtr.Zero) return false;
                IntPtr result;
                IntPtr ok = NativeMethods.SendMessageTimeout(h, NativeMethods.WM_NULL,
                    IntPtr.Zero, IntPtr.Zero, NativeMethods.SMTO_ABORTIFHUNG, 2000, out result);
                return ok != IntPtr.Zero;
            }
            catch { return false; }
        }

        // Poll for responsiveness up to totalMs — a sibling that is
        // itself mid-startup (Defender is scanning its fresh binary)
        // gets a fair chance to raise its window before we judge it.
        public static bool WaitResponsive(int pid, int totalMs)
        {
            int waited = 0;
            while (true)
            {
                if (IsResponsive(pid)) return true;
                if (waited >= totalMs) return false;
                Thread.Sleep(400);
                waited += 400;
            }
        }

        public static bool IsAlive(int pid)
        {
            try
            {
                Process p = Process.GetProcessById(pid);
                bool alive = !p.HasExited;
                p.Dispose();
                return alive;
            }
            catch { return false; }
        }

        public static void Kill(int pid)
        {
            try
            {
                Process p = Process.GetProcessById(pid);
                p.Kill();
                p.Dispose();
            }
            catch { }
        }
    }

    public static class DefenderExclusion
    {
        public enum Result { Added, AlreadyPresent, Failed }

        // The two folders Defender must leave alone: where the binaries
        // live (rescanned on every update otherwise) and where the
        // data/logs live.
        public static List<string> Targets(string installDir, string dataDir)
        {
            List<string> t = new List<string>();
            t.Add(Normalize(installDir));
            string d = Normalize(dataDir);
            if (!ContainsPath(t, d)) t.Add(d);
            return t;
        }

        private static string Normalize(string p)
        {
            string s = (p ?? "").Trim();
            while (s.Length > 3 && (s.EndsWith("\\") || s.EndsWith("/")))
                s = s.Substring(0, s.Length - 1);
            return s;
        }

        private static bool ContainsPath(List<string> list, string p)
        {
            foreach (string s in list)
                if (string.Equals(Normalize(s), Normalize(p), StringComparison.OrdinalIgnoreCase)) return true;
            return false;
        }

        // ---- pure command construction (selftest-covered) ----
        // PowerShell single-quoted literal: an apostrophe inside the
        // value is doubled. Windows paths cannot contain double quotes,
        // so wrapping the -Command value in double quotes is safe.
        public static string PsQuote(string value)
        {
            return "'" + (value ?? "").Replace("'", "''") + "'";
        }

        public static string BuildQueryArguments()
        {
            return "-NoProfile -WindowStyle Hidden -NonInteractive -Command " +
                "\"(Get-MpPreference).ExclusionPath | ForEach-Object { [Console]::WriteLine($_) }\"";
        }

        public static string BuildAddArguments(IList<string> missing)
        {
            StringBuilder sb = new StringBuilder();
            sb.Append("-NoProfile -WindowStyle Hidden -NonInteractive -Command \"Add-MpPreference -ExclusionPath ");
            for (int i = 0; i < missing.Count; i++)
            {
                if (i > 0) sb.Append(",");
                sb.Append(PsQuote(missing[i]));
            }
            sb.Append("\"");
            return sb.ToString();
        }

        public static List<string> ParseExcludedPaths(string output)
        {
            List<string> list = new List<string>();
            if (string.IsNullOrEmpty(output)) return list;
            foreach (string raw in output.Split(new char[] { '\r', '\n' }))
            {
                string s = raw.Trim();
                if (s.Length > 0) list.Add(s);
            }
            return list;
        }

        public static List<string> MissingPaths(IList<string> wanted, IList<string> present)
        {
            List<string> missing = new List<string>();
            foreach (string w in wanted)
                if (!ContainsPath(new List<string>(present), w)) missing.Add(w);
            return missing;
        }

        // ---- the runner (never throws, never blocks startup) ----
        public static Result Ensure(string installDir, string dataDir, out string detail)
        {
            detail = "";
            try
            {
                List<string> wanted = Targets(installDir, dataDir);
                string output;
                if (!RunPowerShell(BuildQueryArguments(), 25000, out output))
                {
                    detail = "تعذّرت قراءة استثناءات Defender الحالية";
                    return Result.Failed;
                }
                List<string> present = ParseExcludedPaths(output);
                List<string> missing = MissingPaths(wanted, present);
                if (missing.Count == 0)
                {
                    detail = "موجود مسبقاً: " + string.Join(" · ", wanted.ToArray());
                    return Result.AlreadyPresent;
                }
                string ignored;
                if (!RunPowerShell(BuildAddArguments(missing), 25000, out ignored))
                {
                    detail = "فشلت إضافة الاستثناء: " + string.Join(" · ", missing.ToArray());
                    return Result.Failed;
                }
                detail = "أُضيف: " + string.Join(" · ", missing.ToArray());
                return Result.Added;
            }
            catch (Exception ex)
            {
                detail = "خطأ أثناء ضبط الاستثناء: " + ex.Message;
                return Result.Failed;
            }
        }

        private static bool RunPowerShell(string arguments, int timeoutMs, out string stdout)
        {
            stdout = "";
            Process p = null;
            try
            {
                ProcessStartInfo psi = new ProcessStartInfo();
                psi.FileName = "powershell.exe";
                psi.Arguments = arguments;
                psi.UseShellExecute = false;
                psi.CreateNoWindow = true;
                psi.RedirectStandardOutput = true;
                psi.RedirectStandardError = true;
                p = Process.Start(psi);
                if (p == null) return false;
                // Drain both streams on helper threads: a full pipe
                // buffer would deadlock a child we only WaitForExit on.
                string[] outBox = new string[1] { "" };
                Thread tOut = new Thread(delegate () { try { outBox[0] = p.StandardOutput.ReadToEnd(); } catch { } }) { IsBackground = true };
                Thread tErr = new Thread(delegate () { try { p.StandardError.ReadToEnd(); } catch { } }) { IsBackground = true };
                tOut.Start();
                tErr.Start();
                if (!p.WaitForExit(timeoutMs))
                {
                    try { p.Kill(); } catch { }
                    return false;
                }
                tOut.Join(3000);
                stdout = outBox[0] ?? "";
                return p.ExitCode == 0;
            }
            catch { return false; }
            finally { if (p != null) { try { p.Dispose(); } catch { } } }
        }
    }
}
