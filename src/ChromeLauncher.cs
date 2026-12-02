// Jusur — «متصفح كروم المحمي»: launches ONE existing Chrome profile
// through Jusur (owner spec, 2026-12-02). The profile's chrome.exe is
// created SUSPENDED, injected with the same JusurHook the WhatsApp
// apps use (its CreateProcess hooks then cover every child), and
// resumed — so the profile exits directly through Jusur's engine on
// the Syrian route, shielded from the system VPN. A profile that is
// already running OUTSIDE Jusur is refused honestly: Chrome's own
// single-instance hand-off would silently route a second launch into
// the unprotected process. Chrome is NOT added to the firewall lock
// set and the guard stays WhatsApp-only; this launcher only starts,
// stops and reports.
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Threading;
using Microsoft.Win32;

namespace Jusur
{
    public sealed class ChromeProfile
    {
        public string Dir = "";    // directory name under "User Data" (e.g. "Default", "Profile 4")
        public string Name = "";   // display name from Local State
    }

    public enum ChromeStateKind { NotInstalled, NoProfiles, Stopped, RunningProtected, RunningOutside }

    public sealed class ChromeView
    {
        public ChromeStateKind State = ChromeStateKind.NotInstalled;
        public string StateText = "";
        public int HookedCount;
        public List<ChromeProfile> Profiles = new List<ChromeProfile>();
        public string SelectedDir = "";
        public bool CanLaunch;
        public bool CanStop;
    }

    public sealed class ChromeLauncher
    {
        private readonly JusurConfig _cfg;
        private readonly HookManager _hooks;
        private readonly EventStore _events;
        private int _rootPid;
        private string _profileDir = "";

        public ChromeLauncher(JusurConfig cfg, HookManager hooks, EventStore events)
        {
            _cfg = cfg;
            _hooks = hooks;
            _events = events;
        }

        public static string UserDataDir
        {
            get
            {
                return Path.Combine(
                    Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                    "Google", "Chrome", "User Data");
            }
        }

        public static string LocalStatePath { get { return Path.Combine(UserDataDir, "Local State"); } }

        // Pure (selftested): profile.info_cache → profiles, in the
        // file's own order. Malformed JSON / missing nodes → empty.
        public static List<ChromeProfile> ParseLocalState(string json)
        {
            List<ChromeProfile> list = new List<ChromeProfile>();
            if (string.IsNullOrEmpty(json)) return list;
            try
            {
                Dictionary<string, object> root = Json.ParseObject(json);
                object profileObj;
                if (!root.TryGetValue("profile", out profileObj)) return list;
                Dictionary<string, object> profile = profileObj as Dictionary<string, object>;
                if (profile == null) return list;
                object cacheObj;
                if (!profile.TryGetValue("info_cache", out cacheObj)) return list;
                Dictionary<string, object> cache = cacheObj as Dictionary<string, object>;
                if (cache == null) return list;
                foreach (KeyValuePair<string, object> kv in cache)
                {
                    string name = kv.Key;
                    Dictionary<string, object> info = kv.Value as Dictionary<string, object>;
                    if (info != null) name = Json.GetString(info, "name", kv.Key);
                    list.Add(new ChromeProfile { Dir = kv.Key, Name = name });
                }
            }
            catch { return new List<ChromeProfile>(); }
            return list;
        }

        public List<ChromeProfile> EnumerateProfiles()
        {
            try
            {
                if (!File.Exists(LocalStatePath)) return new List<ChromeProfile>();
                return ParseLocalState(AtomicFile.ReadAllTextShared(LocalStatePath));
            }
            catch { return new List<ChromeProfile>(); }
        }

        public static string FindChromeExe()
        {
            try
            {
                string[] keys =
                {
                    @"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\chrome.exe"
                };
                foreach (RegistryKey hive in new[] { Registry.LocalMachine, Registry.CurrentUser })
                {
                    try
                    {
                        using (RegistryKey k = hive.OpenSubKey(keys[0]))
                        {
                            if (k != null)
                            {
                                string v = k.GetValue("") as string;
                                if (!string.IsNullOrEmpty(v) && File.Exists(v)) return v;
                            }
                        }
                    }
                    catch { }
                }
            }
            catch { }
            string pf = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
            string pfx = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86);
            string lad = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            string[] candidates =
            {
                Path.Combine(pf, "Google", "Chrome", "Application", "chrome.exe"),
                Path.Combine(pfx, "Google", "Chrome", "Application", "chrome.exe"),
                Path.Combine(lad, "Google", "Chrome", "Application", "chrome.exe")
            };
            foreach (string c in candidates)
                if (File.Exists(c)) return c;
            return null;
        }

        // Pure (selftested).
        public static string BuildArguments(string profileDir)
        {
            return "--profile-directory=\"" + profileDir + "\"";
        }

        // Pure (selftested): which profile directory a chrome.exe
        // command line belongs to. No flag → the "Default" profile.
        public static string ProfileDirOfCommandLine(string commandLine)
        {
            if (string.IsNullOrEmpty(commandLine)) return "Default";
            const string flag = "--profile-directory=";
            int i = commandLine.IndexOf(flag, StringComparison.OrdinalIgnoreCase);
            if (i < 0) return "Default";
            int start = i + flag.Length;
            if (start >= commandLine.Length) return "Default";
            if (commandLine[start] == '"')
            {
                int end = commandLine.IndexOf('"', start + 1);
                if (end < 0) return "Default";
                string v = commandLine.Substring(start + 1, end - start - 1);
                return v.Length > 0 ? v : "Default";
            }
            int end2 = commandLine.IndexOf(' ', start);
            string v2 = end2 < 0 ? commandLine.Substring(start) : commandLine.Substring(start, end2 - start);
            return v2.Length > 0 ? v2 : "Default";
        }

        // Chrome processes (pid → verified-hooked?) from one snapshot.
        private Dictionary<int, bool> ChromeProcesses(List<ProcInfo> snap)
        {
            Dictionary<int, bool> map = new Dictionary<int, bool>();
            foreach (ProcInfo p in snap)
            {
                if (string.Equals(p.ExeName, "chrome.exe", StringComparison.OrdinalIgnoreCase))
                    map[p.Pid] = Injector.VerifiedHooked(p.Pid);
            }
            return map;
        }

        // Returns "" on success (or when the profile already runs
        // protected), else an Arabic error for the user.
        public string Launch(string profileDir)
        {
            string exe = FindChromeExe();
            if (exe == null) return "متصفح كروم غير موجود على هذا الجهاز.";
            if (string.IsNullOrEmpty(profileDir)) return "اختر بروفايل كروم أولاً.";
            ChromeProfile chosen = null;
            foreach (ChromeProfile p in EnumerateProfiles())
                if (p.Dir == profileDir) chosen = p;
            if (chosen == null) return "البروفايل المختار لم يعد موجوداً.";

            List<ProcInfo> snap = ProcessTree.Snapshot();
            Dictionary<int, bool> chrome = ChromeProcesses(snap);
            int protectedRoot = 0;
            foreach (KeyValuePair<int, bool> kv in chrome)
            {
                string cmd = ProcessTree.GetCommandLine(kv.Key);
                if (ProfileDirOfCommandLine(cmd) != profileDir) continue;
                if (!kv.Value)
                {
                    _events.Add("chrome_outside", "warn", "",
                        "البروفايل «" + chosen.Name + "» يعمل خارج جسور (pid " + kv.Key + ")");
                    return "هذا البروفايل يعمل خارج جسور — أغلقه أولاً لتشغيله محمياً.";
                }
                if (protectedRoot == 0) protectedRoot = kv.Key;
            }
            if (protectedRoot > 0)
            {
                // Already running protected (e.g. launched by a previous
                // Jusur session whose hook is still verified): adopt it.
                _rootPid = protectedRoot;
                _profileDir = profileDir;
                return "";
            }

            NativeMethods.STARTUPINFO si = new NativeMethods.STARTUPINFO();
            si.cb = Marshal.SizeOf(typeof(NativeMethods.STARTUPINFO));
            NativeMethods.PROCESS_INFORMATION pi;
            string cmdLine = "\"" + exe + "\" " + BuildArguments(profileDir);
            bool created = NativeMethods.CreateProcessW(exe, cmdLine, IntPtr.Zero, IntPtr.Zero,
                false, NativeMethods.CREATE_SUSPENDED, IntPtr.Zero, null, ref si, out pi);
            if (!created)
            {
                int gle = Marshal.GetLastWin32Error();
                _events.Add("chrome_launch_failed", "error", "", "CreateProcess فشل — win32 " + gle);
                return "تعذّر تشغيل كروم (خطأ نظام " + gle + ").";
            }
            try
            {
                int pid = pi.dwProcessId;
                InjectResult res = Injector.Inject(pid, _hooks.DeployedDll64);
                if (!res.Ok)
                {
                    NativeMethods.TerminateProcess(pi.hProcess, 1);
                    _events.Add("chrome_launch_failed", "error", "",
                        "فشل حقن المحوّل في كروم — pid " + pid + " — " + res);
                    return "فشل حقن محوّل جسور في كروم: " + res;
                }
                NativeMethods.ResumeThread(pi.hThread);
                _rootPid = pid;
                _profileDir = profileDir;
                _events.Add("chrome_started", "ok", "", "البروفايل «" + chosen.Name + "» — root=" + pid);
                return "";
            }
            finally
            {
                try { NativeMethods.CloseHandle(pi.hThread); } catch { }
                try { NativeMethods.CloseHandle(pi.hProcess); } catch { }
            }
        }

        public void Stop()
        {
            int root = _rootPid;
            string dir = _profileDir;
            if (root > 0)
            {
                try
                {
                    Process p = Process.GetProcessById(root);
                    p.CloseMainWindow();
                }
                catch { }
                DateTime deadline = DateTime.UtcNow.AddSeconds(3);
                while (DateTime.UtcNow < deadline)
                {
                    bool alive = false;
                    try { alive = !Process.GetProcessById(root).HasExited; } catch { }
                    if (!alive) break;
                    Thread.Sleep(200);
                }
            }
            // Escalate / sweep: the root's tree + every chrome process
            // still tied to this profile.
            List<ProcInfo> snap = ProcessTree.Snapshot();
            HashSet<int> kill = new HashSet<int>();
            if (root > 0)
                foreach (int pid in ProcessTree.TreeOf(root, snap)) kill.Add(pid);
            if (!string.IsNullOrEmpty(dir))
            {
                foreach (ProcInfo p in snap)
                {
                    if (!string.Equals(p.ExeName, "chrome.exe", StringComparison.OrdinalIgnoreCase)) continue;
                    if (ProfileDirOfCommandLine(ProcessTree.GetCommandLine(p.Pid)) == dir) kill.Add(p.Pid);
                }
            }
            if (kill.Count > 0) ProcessTree.KillForest(kill, root);
            bool hadAnything = root > 0 || kill.Count > 0;
            _rootPid = 0;
            _profileDir = "";
            if (hadAnything) _events.Add("chrome_stopped", "info", "", "");
        }

        public bool IsRunning { get { return _rootPid > 0; } }

        public ChromeView GetView(string selectedDir)
        {
            ChromeView v = new ChromeView();
            v.Profiles = EnumerateProfiles();
            v.SelectedDir = selectedDir ?? "";
            if (FindChromeExe() == null)
            {
                v.State = ChromeStateKind.NotInstalled;
                v.StateText = "كروم غير موجود على هذا الجهاز";
                return v;
            }
            if (v.Profiles.Count == 0)
            {
                v.State = ChromeStateKind.NoProfiles;
                v.StateText = "لا بروفايلات كروم على هذا الجهاز";
                return v;
            }
            List<ProcInfo> snap = ProcessTree.Snapshot();
            Dictionary<int, bool> chrome = ChromeProcesses(snap);
            // Our tracked root still alive?
            if (_rootPid > 0 && chrome.ContainsKey(_rootPid))
            {
                v.State = ChromeStateKind.RunningProtected;
                int hooked = 0;
                HashSet<int> forest = new HashSet<int>(ProcessTree.TreeOf(_rootPid, snap));
                foreach (KeyValuePair<int, bool> kv in chrome)
                {
                    if (!forest.Contains(kv.Key)
                        && ProfileDirOfCommandLine(ProcessTree.GetCommandLine(kv.Key)) == _profileDir)
                        forest.Add(kv.Key);
                }
                foreach (int pid in forest)
                {
                    bool h;
                    if (chrome.TryGetValue(pid, out h) && h) hooked++;
                }
                v.HookedCount = hooked;
                v.StateText = "يعمل محمياً عبر جسور — عمليات محقونة: " + hooked;
                v.CanStop = true;
                return v;
            }
            if (_rootPid > 0) { _rootPid = 0; _profileDir = ""; }
            // Selected profile running outside Jusur?
            foreach (KeyValuePair<int, bool> kv in chrome)
            {
                if (kv.Value) continue;
                if (ProfileDirOfCommandLine(ProcessTree.GetCommandLine(kv.Key)) == v.SelectedDir)
                {
                    v.State = ChromeStateKind.RunningOutside;
                    v.StateText = "يعمل خارج جسور — أغلقه أولاً لتشغيله محمياً";
                    return v;
                }
            }
            v.State = ChromeStateKind.Stopped;
            v.StateText = "متوقف";
            v.CanLaunch = true;
            return v;
        }
    }
}
