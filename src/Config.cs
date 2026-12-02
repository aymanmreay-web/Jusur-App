// Jusur — application configuration (JSON in %ProgramData%\Jusur\config.json).
// Fresh schema (2). An older/foreign config file is never migrated: it is
// renamed aside and a fresh config is created by the first-run wizard.
using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Text;

namespace Jusur
{
    public sealed class JusurConfig
    {
        public const int CurrentSchema = 2;

        public int SocksPort = 1080;
        public int HttpPort = 808;
        public string ExpectedCountry = "SY";
        public int TunnelCheckIntervalSec = 300;
        public string ProxyUser = "jusur";
        public string ProxyPasswordProtected = "";   // base64 DPAPI-LocalMachine
        public bool AllowPrivateTargets = false;
        public int GuardGraceSec = 120;
        public bool GuardCutOnUnverified = true;
        public bool LockEnabled = true;
        public bool HookEnabled = true;
        public string WifiAdapterName = "";          // "" = auto-detect
        public bool FirstRunCompleted = false;
        public string ChromeProfileDir = "";         // Chrome launcher: chosen profile directory ("" = none chosen)

        // Runtime-only:
        public string DataDir;
        public string ConfigPath;
        public string LoadNote = "";                 // set when a legacy/bad file was set aside

        public static string DefaultDataDir
        {
            get
            {
                string pd = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
                return Path.Combine(pd, "Jusur");
            }
        }

        public static JusurConfig Load(string dataDir)
        {
            JusurConfig c = new JusurConfig();
            c.DataDir = dataDir;
            c.ConfigPath = Path.Combine(dataDir, "config.json");
            Directory.CreateDirectory(dataDir);
            if (!File.Exists(c.ConfigPath)) return c;
            try
            {
                string text = AtomicFile.ReadAllTextShared(c.ConfigPath);
                Dictionary<string, object> d = Json.ParseObject(text);
                int schema = Json.GetInt(d, "schema", 0);
                if (schema != CurrentSchema)
                {
                    string aside = Path.Combine(dataDir, "config.legacy-" +
                        DateTime.Now.ToString("yyyyMMdd-HHmmss", CultureInfo.InvariantCulture) + ".bak");
                    File.Copy(c.ConfigPath, aside, true);
                    File.Delete(c.ConfigPath);
                    c.LoadNote = "legacy-config-set-aside";
                    return c;
                }
                c.SocksPort = Json.GetInt(d, "socksPort", c.SocksPort);
                c.HttpPort = Json.GetInt(d, "httpPort", c.HttpPort);
                c.ExpectedCountry = Json.GetString(d, "expectedCountry", c.ExpectedCountry);
                c.TunnelCheckIntervalSec = Json.GetInt(d, "tunnelCheckIntervalSec", c.TunnelCheckIntervalSec);
                c.ProxyUser = Json.GetString(d, "proxyUser", c.ProxyUser);
                c.ProxyPasswordProtected = Json.GetString(d, "proxyPasswordProtected", "");
                c.AllowPrivateTargets = Json.GetBool(d, "allowPrivateTargets", c.AllowPrivateTargets);
                c.GuardGraceSec = Json.GetInt(d, "guardGraceSec", c.GuardGraceSec);
                c.GuardCutOnUnverified = Json.GetBool(d, "guardCutOnUnverified", c.GuardCutOnUnverified);
                c.LockEnabled = Json.GetBool(d, "lockEnabled", c.LockEnabled);
                c.HookEnabled = Json.GetBool(d, "hookEnabled", c.HookEnabled);
                c.WifiAdapterName = Json.GetString(d, "wifiAdapterName", "");
                c.FirstRunCompleted = Json.GetBool(d, "firstRunCompleted", false);
                c.ChromeProfileDir = Json.GetString(d, "chromeProfileDir", "");
                c.Validate();
                return c;
            }
            catch (Exception ex)
            {
                try
                {
                    string aside = Path.Combine(dataDir, "config.bad-" +
                        DateTime.Now.ToString("yyyyMMdd-HHmmss", CultureInfo.InvariantCulture) + ".bak");
                    File.Copy(c.ConfigPath, aside, true);
                    File.Delete(c.ConfigPath);
                }
                catch { }
                JusurConfig fresh = new JusurConfig();
                fresh.DataDir = dataDir;
                fresh.ConfigPath = c.ConfigPath;
                fresh.LoadNote = "bad-config-set-aside: " + ex.Message;
                return fresh;
            }
        }

        // Clamps values into the supported ranges; returns human-readable fixes.
        public List<string> Validate()
        {
            List<string> fixes = new List<string>();
            if (SocksPort < 1 || SocksPort > 65535) { SocksPort = 1080; fixes.Add("socksPort"); }
            if (HttpPort < 1 || HttpPort > 65535) { HttpPort = 808; fixes.Add("httpPort"); }
            if (HttpPort == SocksPort) { HttpPort = SocksPort == 808 ? 809 : 808; fixes.Add("httpPort-distinct"); }
            if (TunnelCheckIntervalSec < 30) { TunnelCheckIntervalSec = 30; fixes.Add("tunnelCheckIntervalSec"); }
            if (TunnelCheckIntervalSec > 3600) { TunnelCheckIntervalSec = 3600; fixes.Add("tunnelCheckIntervalSec"); }
            if (GuardGraceSec < 10) { GuardGraceSec = 10; fixes.Add("guardGraceSec"); }
            if (GuardGraceSec > 3600) { GuardGraceSec = 3600; fixes.Add("guardGraceSec"); }
            if (string.IsNullOrWhiteSpace(ExpectedCountry)) ExpectedCountry = "SY";
            ExpectedCountry = ExpectedCountry.Trim().ToUpperInvariant();
            if (string.IsNullOrWhiteSpace(ProxyUser)) ProxyUser = "jusur";
            return fixes;
        }

        public string ToJson()
        {
            StringBuilder sb = new StringBuilder();
            sb.Append("{\r\n");
            sb.Append("  \"schema\": ").Append(CurrentSchema).Append(",\r\n");
            sb.Append("  \"socksPort\": ").Append(SocksPort).Append(",\r\n");
            sb.Append("  \"httpPort\": ").Append(HttpPort).Append(",\r\n");
            sb.Append("  \"expectedCountry\": ").Append(Json.Q(ExpectedCountry)).Append(",\r\n");
            sb.Append("  \"tunnelCheckIntervalSec\": ").Append(TunnelCheckIntervalSec).Append(",\r\n");
            sb.Append("  \"proxyUser\": ").Append(Json.Q(ProxyUser)).Append(",\r\n");
            sb.Append("  \"proxyPasswordProtected\": ").Append(Json.Q(ProxyPasswordProtected)).Append(",\r\n");
            sb.Append("  \"allowPrivateTargets\": ").Append(AllowPrivateTargets ? "true" : "false").Append(",\r\n");
            sb.Append("  \"guardGraceSec\": ").Append(GuardGraceSec).Append(",\r\n");
            sb.Append("  \"guardCutOnUnverified\": ").Append(GuardCutOnUnverified ? "true" : "false").Append(",\r\n");
            sb.Append("  \"lockEnabled\": ").Append(LockEnabled ? "true" : "false").Append(",\r\n");
            sb.Append("  \"hookEnabled\": ").Append(HookEnabled ? "true" : "false").Append(",\r\n");
            sb.Append("  \"wifiAdapterName\": ").Append(Json.Q(WifiAdapterName)).Append(",\r\n");
            sb.Append("  \"firstRunCompleted\": ").Append(FirstRunCompleted ? "true" : "false").Append(",\r\n");
            sb.Append("  \"chromeProfileDir\": ").Append(Json.Q(ChromeProfileDir)).Append("\r\n");
            sb.Append("}\r\n");
            return sb.ToString();
        }

        public void Save()
        {
            Validate();
            AtomicFile.WriteAllText(ConfigPath, ToJson());
        }

        public void SetProxyPassword(string plain)
        {
            ProxyPasswordProtected = Dpapi.ProtectBase64(plain ?? "");
        }

        public string GetProxyPassword()
        {
            if (string.IsNullOrEmpty(ProxyPasswordProtected)) return "";
            return Dpapi.UnprotectBase64(ProxyPasswordProtected);
        }

        public bool HasProxyPassword { get { return !string.IsNullOrEmpty(ProxyPasswordProtected); } }
    }

    // Pure validation for the settings dialog's numeric text fields.
    // Latin digits only (the owner's numerals standard — Arabic-Indic
    // digits are rejected, never silently reinterpreted). Shared by
    // SettingsForm (which shows the returned message inline) and by
    // SelfTest. Returns null and sets value on success; otherwise an
    // Arabic error message (the caller prefixes the field's caption).
    public static class IntField
    {
        public static string Check(string text, int min, int max, out int value)
        {
            value = 0;
            string t = (text ?? "").Trim();
            if (t.Length == 0) return "الحقل فارغ — أدخل رقماً.";
            long acc = 0;
            foreach (char ch in t)
            {
                if (ch < '0' || ch > '9') return "أدخل أرقاماً لاتينية فقط (0-9).";
                acc = acc * 10 + (ch - '0');
                if (acc > 1000000000L) return "الرقم أكبر من المسموح (" + max + ").";
            }
            if (acc < min || acc > max) return "القيمة يجب أن تكون بين " + min + " و" + max + ".";
            value = (int)acc;
            return null;
        }
    }
}
