// Jusur — redirector deployment + injection sweep.
// Deploys JusurHook64/32.dll + hook.cfg into %ProgramData%\Jusur\hook and
// injects the launched apps' process trees. hook.cfg is the exact contract
// JusurHook.c parses: key=value lines, keys proxyHost / proxyPort /
// proxyUser / proxyPasswordProtected (base64 DPAPI-LocalMachine blob).
using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using System.Text;

namespace Jusur
{
    public sealed class HookSweepResult
    {
        public int HookedNow;                 // processes carrying the marker
        public List<int> NewlyHooked = new List<int>();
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
                CopyIfDifferent(SourceDll64, DeployedDll64);
                CopyIfDifferent(SourceDll32, DeployedDll32);
                AtomicFile.WriteAllText(CfgPath, BuildHookCfg(_cfg));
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

        // Inject every tree process that lacks the marker. 64-bit targets get
        // JusurHook64.dll. A 32-bit target cannot be injected from this
        // 64-bit process (LoadLibraryW address width differs) — reported
        // honestly as a failure; children of hooked processes are covered by
        // the DLL's own CreateProcess hook in their own bitness.
        public HookSweepResult Sweep(IEnumerable<int> treePids)
        {
            HookSweepResult r = new HookSweepResult();
            foreach (int pid in treePids)
            {
                if (pid <= 0) continue;
                if (Injector.IsHooked(pid)) { r.HookedNow++; continue; }
                bool known;
                bool is64 = Injector.Is64BitTarget(pid, out known);
                if (known && !is64)
                {
                    r.Failures[pid] = "32-bit target (cannot inject from the 64-bit app)";
                    continue;
                }
                string err = Injector.Inject(pid, DeployedDll64);
                if (err.Length == 0) { r.HookedNow++; r.NewlyHooked.Add(pid); }
                else r.Failures[pid] = err;
            }
            return r;
        }
    }
}
