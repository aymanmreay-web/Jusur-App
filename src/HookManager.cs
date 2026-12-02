// Jusur — redirector deployment + injection sweep.
// Deploys JusurHook64/32.dll + hook.cfg into %ProgramData%\Jusur\hook and
// injects the launched apps' process trees. hook.cfg is the exact contract
// JusurHook.c parses: key=value lines, keys proxyHost / proxyPort /
// proxyUser / proxyPasswordProtected (base64 DPAPI-LocalMachine blob).
using System;
using System.Collections.Generic;
using System.IO;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;

namespace Jusur
{
    public sealed class HookSweepResult
    {
        public int HookedNow;                 // processes carrying the marker
        public List<int> NewlyHooked = new List<int>();
        public List<int> Attempts = new List<int>();   // pids an Inject() call was made for (this sweep)
        public Dictionary<int, string> Failures = new Dictionary<int, string>();  // pid → detail (this sweep)
    }

    public sealed class HookManager
    {
        private readonly JusurConfig _cfg;
        private readonly string _appDir;
        public string HookDir { get; private set; }
        public bool Deployed { get; private set; }
        public string LastError = "";

        public HookManager(JusurConfig cfg, string dataDir, string appDir)
        {
            _cfg = cfg;
            _appDir = appDir;
            HookDir = Path.Combine(dataDir, "hook");
        }

        public string SourceDll64 { get { return Path.Combine(_appDir, "hook", "JusurHook64.dll"); } }
        public string SourceDll32 { get { return Path.Combine(_appDir, "hook", "JusurHook32.dll"); } }
        public string DeployedDll64 { get { return Path.Combine(HookDir, "JusurHook64.dll"); } }
        public string DeployedDll32 { get { return Path.Combine(HookDir, "JusurHook32.dll"); } }
        public string CfgPath { get { return Path.Combine(HookDir, "hook.cfg"); } }
        public string LogsDir { get { return Path.Combine(HookDir, "logs"); } }
        public string LastAclError = "";

        // ALL APPLICATION PACKAGES — the SID every AppContainer process
        // (WhatsApp's WebView2 children) carries. Without an explicit
        // grant for it, those processes cannot READ the deployed DLL or
        // hook.cfg: the data-dir ACL names only SYSTEM, Administrators
        // and the interactive Users group, and a low-box token's file
        // access is decided by this SID and its capability SIDs, not by
        // the Users group. The result on the owner's machine
        // (2026-12-02): LoadLibraryW returned NULL inside the WebView2
        // children and no marker ever appeared.
        public const string AllApplicationPackagesSid = "S-1-15-2-1";

        // ALL RESTRICTED APPLICATION PACKAGES — 1.0.6 granted ONLY
        // AllApplicationPackagesSid above and the field report (owner,
        // 2026-12-02 05:55-05:56, still on 1.0.6) still shows
        // "LoadLibraryW returned NULL" for every msedgewebview2.exe
        // CHILD (renderer/GPU/utility) while the WebView2 BROWSER root
        // process and plain WhatsApp Beta process inject fine. That
        // split is the signature of a RESTRICTED AppContainer token:
        // WebView2's renderer/GPU/utility processes run with a LowBox
        // token that carries a restricted-SID list, and Windows' access
        // check for such a token requires the DACL to satisfy BOTH the
        // normal group list AND the restricted-SID list separately. The
        // restricted-SID list replaces S-1-15-2-1 with S-1-15-2-2 (ALL
        // RESTRICTED APPLICATION PACKAGES) for exactly this process
        // class — granting only the first SID passes the first check
        // and fails the second, so CreateFile/MapViewOfFile on the DLL
        // is denied and LoadLibraryW returns NULL, while the
        // non-restricted browser-root AppContainer (which still carries
        // S-1-15-2-1 in BOTH lists) loads it fine. Grant both SIDs.
        public const string AllRestrictedApplicationPackagesSid = "S-1-15-2-2";

        public string HookLogPath(int pid)
        {
            string inLogs = Path.Combine(LogsDir, "hook-" + pid + ".log");
            if (File.Exists(inLogs)) return inLogs;
            return Path.Combine(HookDir, "hook-" + pid + ".log");   // legacy spot (pre-1.0.6 DLLs)
        }

        // The last line the hook DLL itself wrote inside that process —
        // the DLL-side half of the injection evidence (it records cfg /
        // DPAPI / hook-install failures with their Win32 codes).
        public string HookLogTail(int pid)
        {
            try
            {
                string path = HookLogPath(pid);
                if (!File.Exists(path)) return "";
                string text = AtomicFile.ReadAllTextShared(path);
                if (string.IsNullOrEmpty(text)) return "";
                string[] lines = text.Split(new char[] { '\n' });
                for (int i = lines.Length - 1; i >= 0; i--)
                {
                    string line = lines[i].Trim();
                    if (line.Length > 0) return line.Length > 300 ? line.Substring(0, 300) : line;
                }
            }
            catch { }
            return "";
        }

        // Adds (never replaces) the AppContainer grants: read+execute
        // on the hook folder (inherited by the DLLs and hook.cfg) and
        // modify on the logs subfolder so an AppContainer process can
        // create its per-process log there. The DLLs themselves stay
        // read-only for package processes — Modify is confined to logs.
        // 1.0.9: the PARENT folder (%ProgramData%\Jusur itself) gets
        // the same two-SID read+execute grant: a lowbox token walking
        // the path C:\ProgramData\Jusur\hook\JusurHook64.dll must pass
        // an access check on EVERY component, and the grants below
        // cover only the last two. A parent-grant failure is reported
        // through `error` but does not fail the call — the core grants
        // are the load-bearing ones.
        public bool ApplyHookAcls(out string error)
        {
            error = "";
            try
            {
                SecurityIdentifier appPackages = new SecurityIdentifier(AllApplicationPackagesSid);
                SecurityIdentifier restrictedPackages = new SecurityIdentifier(AllRestrictedApplicationPackagesSid);
                InheritanceFlags inherit = InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit;
                AddDirectoryRule(HookDir, new FileSystemAccessRule(appPackages,
                    FileSystemRights.ReadAndExecute, inherit, PropagationFlags.None, AccessControlType.Allow));
                AddDirectoryRule(HookDir, new FileSystemAccessRule(restrictedPackages,
                    FileSystemRights.ReadAndExecute, inherit, PropagationFlags.None, AccessControlType.Allow));
                AddDirectoryRule(HookDir, new FileSystemAccessRule(
                    new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null),
                    FileSystemRights.ReadAndExecute, inherit, PropagationFlags.None, AccessControlType.Allow));
                AddDirectoryRule(LogsDir, new FileSystemAccessRule(appPackages,
                    FileSystemRights.Modify, inherit, PropagationFlags.None, AccessControlType.Allow));
                AddDirectoryRule(LogsDir, new FileSystemAccessRule(restrictedPackages,
                    FileSystemRights.Modify, inherit, PropagationFlags.None, AccessControlType.Allow));
                string parentError = "";
                try
                {
                    string parent = Path.GetDirectoryName(HookDir);
                    if (!string.IsNullOrEmpty(parent))
                    {
                        AddDirectoryRule(parent, new FileSystemAccessRule(appPackages,
                            FileSystemRights.ReadAndExecute, inherit, PropagationFlags.None, AccessControlType.Allow));
                        AddDirectoryRule(parent, new FileSystemAccessRule(restrictedPackages,
                            FileSystemRights.ReadAndExecute, inherit, PropagationFlags.None, AccessControlType.Allow));
                    }
                }
                catch (Exception pex) { parentError = "parent-dir grant: " + pex.Message; }
                error = parentError;
                return true;
            }
            catch (Exception ex)
            {
                error = ex.Message;
                return false;
            }
        }

        private static void AddDirectoryRule(string dir, FileSystemAccessRule rule)
        {
            DirectoryInfo di = new DirectoryInfo(dir);
            if (!di.Exists) di.Create();
            DirectorySecurity sec = di.GetAccessControl();
            sec.AddAccessRule(rule);
            di.SetAccessControl(sec);
        }

        public static string BuildHookCfg(JusurConfig cfg)
        {
            StringBuilder sb = new StringBuilder();
            sb.Append("proxyHost=127.0.0.1\r\n");
            sb.Append("proxyPort=").Append(cfg.SocksPort).Append("\r\n");
            sb.Append("proxyUser=").Append(cfg.ProxyUser).Append("\r\n");
            sb.Append("proxyPasswordProtected=").Append(cfg.ProxyPasswordProtected ?? "").Append("\r\n");
            return sb.ToString();
        }

        // Mirror of the parser inside JusurHook.c (LoadConfig): lines split on
        // \n, trailing \r/space/tab trimmed, split on the first '=', value
        // left-trimmed of space/tab, keys matched case-insensitively.
        public static Dictionary<string, string> ParseHookCfg(string text)
        {
            Dictionary<string, string> d = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            if (text == null) return d;
            foreach (string rawLine in text.Split(new char[] { '\n' }))
            {
                string line = rawLine.TrimEnd('\r', ' ', '\t');
                int eq = line.IndexOf('=');
                if (eq < 0) continue;
                string key = line.Substring(0, eq);
                string val = line.Substring(eq + 1).TrimStart(' ', '\t');
                d[key] = val;
            }
            return d;
        }

        public bool Deploy()
        {
            try
            {
                Directory.CreateDirectory(HookDir);
                Directory.CreateDirectory(LogsDir);
                CopyIfDifferent(SourceDll64, DeployedDll64);
                CopyIfDifferent(SourceDll32, DeployedDll32);
                AtomicFile.WriteAllText(CfgPath, BuildHookCfg(_cfg));
                // The AppContainer grants must land BEFORE any target
                // process is asked to load the DLL (see the SID note
                // above). A failure is reported, not fatal: full-trust
                // processes inject fine without them. aclErr is kept
                // even on success — since 1.0.9 it can carry the
                // non-fatal parent-dir grant failure, which the caller
                // surfaces as the same hook_acl_failed warning.
                string aclErr;
                ApplyHookAcls(out aclErr);
                LastAclError = aclErr;
                string err;
                if (!VerifyDll(DeployedDll64, out err)) { LastError = "JusurHook64.dll: " + err; Deployed = false; return false; }
                if (!VerifyDll(DeployedDll32, out err)) { LastError = "JusurHook32.dll: " + err; Deployed = false; return false; }
                // Read back the cfg and confirm the DLL-side parser sees the
                // same values we wrote (writer/parser agreement, every time).
                Dictionary<string, string> parsed = ParseHookCfg(AtomicFile.ReadAllTextShared(CfgPath));
                string port;
                if (!parsed.TryGetValue("proxyPort", out port) || port != _cfg.SocksPort.ToString())
                {
                    LastError = "hook.cfg read-back mismatch";
                    Deployed = false;
                    return false;
                }
                LastError = "";
                Deployed = true;
                return true;
            }
            catch (Exception ex)
            {
                LastError = ex.Message;
                Deployed = false;
                return false;
            }
        }

        private static void CopyIfDifferent(string src, string dst)
        {
            if (!File.Exists(src)) throw new FileNotFoundException("Hook DLL missing from the installation", src);
            if (File.Exists(dst) && HashOf(src) == HashOf(dst)) return;
            string tmp = dst + ".tmp-" + Guid.NewGuid().ToString("N");
            File.Copy(src, tmp, true);
            if (File.Exists(dst))
            {
                try { File.Replace(tmp, dst, null); }
                catch { File.Copy(tmp, dst, true); File.Delete(tmp); }
            }
            else File.Move(tmp, dst);
        }

        private static string HashOf(string path)
        {
            using (SHA256 sha = SHA256.Create())
            using (FileStream fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
                return BitConverter.ToString(sha.ComputeHash(fs));
        }

        // A deployed DLL must be a PE file that exports JusurHookVersion.
        public static bool VerifyDll(string path, out string error)
        {
            error = "";
            try
            {
                byte[] bytes = File.ReadAllBytes(path);
                if (bytes.Length < 64 || bytes[0] != (byte)'M' || bytes[1] != (byte)'Z')
                {
                    error = "not a PE file";
                    return false;
                }
                string ascii = Encoding.ASCII.GetString(bytes);
                if (!ascii.Contains("JusurHookVersion"))
                {
                    error = "JusurHookVersion export not found";
                    return false;
                }
                return true;
            }
            catch (Exception ex)
            {
                error = ex.Message;
                return false;
            }
        }

        // The DLL names in a PE file's import directory, in file
        // order. Pure byte parsing (no loader involved) so the
        // selftest can assert the hook DLLs' import diet on any host:
        // since 1.0.9 they must name ONLY real system DLLs — an
        // api-ms-win-* entry means the CRT crept back into the link
        // and lowbox loaders may refuse the DLL again.
        public static List<string> ImportedDllNames(string path)
        {
            List<string> names = new List<string>();
            byte[] b = File.ReadAllBytes(path);
            if (b.Length < 0x40 || b[0] != (byte)'M' || b[1] != (byte)'Z') return names;
            int pe = (int)BitConverter.ToUInt32(b, 0x3C);
            if (pe < 0 || pe + 24 > b.Length) return names;
            if (b[pe] != (byte)'P' || b[pe + 1] != (byte)'E') return names;
            int sections = BitConverter.ToUInt16(b, pe + 6);
            int optSize = BitConverter.ToUInt16(b, pe + 20);
            int opt = pe + 24;
            if (opt + optSize > b.Length) return names;
            ushort magic = BitConverter.ToUInt16(b, opt);
            int dirBase = opt + (magic == 0x20B ? 112 : 96);
            if (dirBase + 16 > b.Length) return names;
            uint impRva = BitConverter.ToUInt32(b, dirBase + 8);
            if (impRva == 0) return names;
            int secBase = opt + optSize;
            // RVA → file offset through the section table.
            Func<uint, int> toOff = delegate (uint rva)
            {
                for (int i = 0; i < sections; i++)
                {
                    int s = secBase + i * 40;
                    if (s + 40 > b.Length) break;
                    uint va = BitConverter.ToUInt32(b, s + 12);
                    uint vs = BitConverter.ToUInt32(b, s + 8);
                    uint raw = BitConverter.ToUInt32(b, s + 20);
                    if (rva >= va && rva < va + vs) return (int)(raw + (rva - va));
                }
                return -1;
            };
            int desc = toOff(impRva);
            if (desc < 0) return names;
            for (int i = 0; i < 256; i++)
            {
                int d = desc + i * 20;
                if (d + 20 > b.Length) break;
                uint nameRva = BitConverter.ToUInt32(b, d + 12);
                if (nameRva == 0) break;
                int no = toOff(nameRva);
                if (no < 0 || no >= b.Length) continue;
                int end = no;
                while (end < b.Length && b[end] != 0) end++;
                names.Add(Encoding.ASCII.GetString(b, no, end - no));
            }
            return names;
        }

        // Inject every forest process whose hook presence is not yet
        // VERIFIED (marker visible or DLL found in its module list).
        // 64-bit targets get JusurHook64.dll. A 32-bit target cannot be
        // injected from this 64-bit process (LoadLibraryW address width
        // differs) — reported honestly as a failure; children of hooked
        // processes are covered by the DLL's own CreateProcess hook in
        // their own bitness. Failure values carry the injector's stage
        // + detail so the event log names the exact failing step.
        public HookSweepResult Sweep(IEnumerable<int> treePids)
        {
            HookSweepResult r = new HookSweepResult();
            foreach (int pid in treePids)
            {
                if (pid <= 0) continue;
                if (Injector.VerifiedHooked(pid)) { r.HookedNow++; continue; }
                bool known;
                bool is64 = Injector.Is64BitTarget(pid, out known);
                if (known && !is64)
                {
                    r.Failures[pid] = "bitness: 32-bit target (cannot inject from the 64-bit app)";
                    continue;
                }
                r.Attempts.Add(pid);
                InjectResult res = Injector.Inject(pid, DeployedDll64);
                if (res.Ok) { r.HookedNow++; r.NewlyHooked.Add(pid); }
                else r.Failures[pid] = res.ToString();
            }
            return r;
        }

        // One immediate injection attempt for a single pid — the leak
        // path uses it when a forest process is caught talking
        // directly without any recorded sweep attempt (1.0.9: pid 7608
        // leaked in the 1.0.7 report with no attempt on record).
        // Returns "" on success, the failure detail otherwise.
        public string InjectOne(int pid)
        {
            if (pid <= 0) return "invalid pid";
            if (Injector.VerifiedHooked(pid)) return "";
            bool known;
            bool is64 = Injector.Is64BitTarget(pid, out known);
            if (known && !is64)
                return "bitness: 32-bit target (cannot inject from the 64-bit app)";
            InjectResult res = Injector.Inject(pid, DeployedDll64);
            return res.Ok ? "" : res.ToString();
        }
    }
}
