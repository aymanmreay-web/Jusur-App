// Jusur — self-update. The app checks a manifest published on the
// product's own update channel, downloads the new binaries into a
// staging folder, verifies every file's SHA-256 against the manifest,
// and hands the swap to Jusur.exe itself running in --apply-update
// mode. No external updater, no scripts: the same single executable
// does everything.
//
// Safety rules:
//  - an update is never applied while WhatsApp is launched/hooked
//    through Jusur (the user is asked to stop it first);
//  - a hash mismatch aborts the whole update before anything moves;
//  - the previous binaries are kept as *.bak for one generation;
//  - the swap supervisor relaunches the new build and watches for its
//    start confirmation; a build that dies unconfirmed is rolled back
//    to the .bak files automatically;
//  - the automatic check is silent: no dialog when up-to-date or when
//    the check itself fails (offline) — one event line only.
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Windows.Forms;

namespace Jusur
{
    public static class JusurVersion
    {
        // THE single source of truth for the product version.
        // installer\Jusur.iss (MyAppVersion), src\app.manifest
        // (assemblyIdentity version) and update\manifest.json must all
        // carry this same value; bump all of them together.
        public const string Current = "1.0.9";
    }

    public sealed class UpdateFileEntry
    {
        public string Name = "";      // path inside the install dir, e.g. "hook/JusurHook64.dll"
        public string Sha256 = "";    // hex SHA-256 of the DECODED binary
        public string Url = "";
        public string Encoding = "";  // "" / "none" = raw bytes; "base64" = base64 text payload
    }

    public sealed class UpdateManifest
    {
        public string Version = "";
        public string Notes = "";
        public List<UpdateFileEntry> Files = new List<UpdateFileEntry>();
    }

    public static class Updater
    {
        public const string ManifestUrl =
            "https://raw.githubusercontent.com/aymanmreay-web/Jusur-App/main/update/manifest.json";

        public static string StagingDir(string dataDir)
        {
            return Path.Combine(dataDir, "update", "staging");
        }

        public static string UpdateDir(string dataDir)
        {
            return Path.Combine(dataDir, "update");
        }

        // ---------------- version compare (pure) ----------------
        public static int CompareVersions(string a, string b)
        {
            int[] pa = ParseVersion(a);
            int[] pb = ParseVersion(b);
            int n = Math.Max(pa.Length, pb.Length);
            for (int i = 0; i < n; i++)
            {
                int x = i < pa.Length ? pa[i] : 0;
                int y = i < pb.Length ? pb[i] : 0;
                if (x != y) return x < y ? -1 : 1;
            }
            return 0;
        }

        public static bool IsNewer(string candidate, string current)
        {
            return CompareVersions(candidate, current) > 0;
        }

        private static int[] ParseVersion(string v)
        {
            if (string.IsNullOrWhiteSpace(v)) return new int[0];
            string[] parts = v.Trim().Split(new char[] { '.' });
            int[] nums = new int[parts.Length];
            for (int i = 0; i < parts.Length; i++)
            {
                int n;
                nums[i] = int.TryParse(parts[i].Trim(), out n) ? n : 0;
            }
            return nums;
        }

        // ---------------- manifest (pure) ----------------
        public static UpdateManifest ParseManifest(string json)
        {
            try
            {
                Dictionary<string, object> d = Json.ParseObject(json);
                UpdateManifest m = new UpdateManifest();
                m.Version = Json.GetString(d, "version", "");
                m.Notes = Json.GetString(d, "notes", "");
                if (m.Version.Length == 0) return null;
                object filesObj;
                if (d.TryGetValue("files", out filesObj))
                {
                    List<object> files = filesObj as List<object>;
                    if (files == null) return null;
                    foreach (object o in files)
                    {
                        Dictionary<string, object> fd = o as Dictionary<string, object>;
                        if (fd == null) return null;
                        UpdateFileEntry e = new UpdateFileEntry();
                        e.Name = Json.GetString(fd, "name", "");
                        e.Sha256 = Json.GetString(fd, "sha256", "");
                        e.Url = Json.GetString(fd, "url", "");
                        e.Encoding = Json.GetString(fd, "encoding", "");
                        if (e.Name.Length == 0 || e.Sha256.Length == 0 || e.Url.Length == 0) return null;
                        m.Files.Add(e);
                    }
                }
                if (m.Files.Count == 0) return null;
                return m;
            }
            catch { return null; }
        }

        // ---------------- hashing (pure) ----------------
        public static string Sha256Hex(byte[] data)
        {
            using (SHA256 sha = SHA256.Create())
            {
                byte[] h = sha.ComputeHash(data);
                StringBuilder sb = new StringBuilder(h.Length * 2);
                foreach (byte b in h) sb.Append(b.ToString("x2"));
                return sb.ToString();
            }
        }

        public static string Sha256File(string path)
        {
            using (FileStream fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read))
            using (SHA256 sha = SHA256.Create())
            {
                byte[] h = sha.ComputeHash(fs);
                StringBuilder sb = new StringBuilder(h.Length * 2);
                foreach (byte b in h) sb.Append(b.ToString("x2"));
                return sb.ToString();
            }
        }

        public static bool VerifyFile(string path, string expectedSha256)
        {
            try
            {
                if (!File.Exists(path)) return false;
                return string.Equals(Sha256File(path), (expectedSha256 ?? "").Trim(),
                    StringComparison.OrdinalIgnoreCase);
            }
            catch { return false; }
        }

        // Decode a downloaded payload according to its manifest encoding
        // and verify it. Returns the binary bytes, or null on any failure.
        public static byte[] DecodePayload(byte[] payload, string encoding, string expectedSha256)
        {
            try
            {
                byte[] data = payload;
                if (string.Equals(encoding, "base64", StringComparison.OrdinalIgnoreCase))
                {
                    string text = Encoding.ASCII.GetString(payload).Trim();
                    data = Convert.FromBase64String(text);
                }
                if (!string.Equals(Sha256Hex(data), (expectedSha256 ?? "").Trim(),
                        StringComparison.OrdinalIgnoreCase))
                    return null;
                return data;
            }
            catch { return null; }
        }

        // ---------------- network ----------------
        private static byte[] HttpGet(string url, int timeoutMs)
        {
            try { ServicePointManager.SecurityProtocol |= SecurityProtocolType.Tls12; }
            catch { }
            HttpWebRequest req = (HttpWebRequest)WebRequest.Create(url);
            req.Timeout = timeoutMs;
            req.ReadWriteTimeout = timeoutMs;
            req.UserAgent = "Jusur-Updater/" + JusurVersion.Current;
            using (HttpWebResponse resp = (HttpWebResponse)req.GetResponse())
            using (Stream s = resp.GetResponseStream())
            using (MemoryStream ms = new MemoryStream())
            {
                byte[] buf = new byte[65536];
                int n;
                while ((n = s.Read(buf, 0, buf.Length)) > 0) ms.Write(buf, 0, n);
                return ms.ToArray();
            }
        }

        // Null on ANY failure (offline, bad manifest, HTTP error): the
        // caller decides whether that deserves a sound (manual) or not
        // (automatic).
        public static UpdateManifest FetchManifest(int timeoutMs)
        {
            try
            {
                byte[] raw = HttpGet(ManifestUrl, timeoutMs);
                return ParseManifest(Encoding.UTF8.GetString(raw));
            }
            catch { return null; }
        }

        // Downloads every manifest file into the staging dir, decoding
        // and hash-verifying each one. All-or-nothing: any failure
        // empties the staging dir and reports the failing file.
        public static bool DownloadToStaging(UpdateManifest m, string stagingDir, out string error)
        {
            error = "";
            try
            {
                if (Directory.Exists(stagingDir)) Directory.Delete(stagingDir, true);
                Directory.CreateDirectory(stagingDir);
                foreach (UpdateFileEntry e in m.Files)
                {
                    byte[] payload = HttpGet(e.Url, 30000);
                    byte[] data = DecodePayload(payload, e.Encoding, e.Sha256);
                    if (data == null)
                    {
                        error = "فشل التحقق من بصمة الملف: " + e.Name;
                        try { Directory.Delete(stagingDir, true); } catch { }
                        return false;
                    }
                    string dest = Path.Combine(stagingDir, e.Name.Replace('/', Path.DirectorySeparatorChar));
                    Directory.CreateDirectory(Path.GetDirectoryName(dest));
                    File.WriteAllBytes(dest, data);
                }
                // Keep the manifest beside the files: the apply step
                // reads the target list and version from it.
                File.WriteAllText(Path.Combine(stagingDir, "manifest.json"),
                    ManifestToJson(m), new UTF8Encoding(false));
                return true;
            }
            catch (Exception ex)
            {
                error = ex.Message;
                try { if (Directory.Exists(stagingDir)) Directory.Delete(stagingDir, true); } catch { }
                return false;
            }
        }

        public static string ManifestToJson(UpdateManifest m)
        {
            StringBuilder sb = new StringBuilder();
            sb.Append("{\r\n");
            sb.Append("  \"version\": ").Append(Json.Q(m.Version)).Append(",\r\n");
            sb.Append("  \"notes\": ").Append(Json.Q(m.Notes)).Append(",\r\n");
            sb.Append("  \"files\": [");
            for (int i = 0; i < m.Files.Count; i++)
            {
                UpdateFileEntry e = m.Files[i];
                if (i > 0) sb.Append(",");
                sb.Append("\r\n    { \"name\": ").Append(Json.Q(e.Name))
                  .Append(", \"sha256\": ").Append(Json.Q(e.Sha256))
                  .Append(", \"url\": ").Append(Json.Q(e.Url))
                  .Append(", \"encoding\": ").Append(Json.Q(e.Encoding)).Append(" }");
            }
            sb.Append("\r\n  ]\r\n}\r\n");
            return sb.ToString();
        }

        // ---------------- start confirmation / rollback ----------------
        // Called by the new build early in Main: if a swap is waiting for
        // confirmation, confirm it (event + flag for the supervisor) and
        // clear the pending marker. The *.bak files stay — they are the
        // one-generation safety net, replaced by the next update.
        public static void ConfirmPendingUpdate(EventStore events, string dataDir)
        {
            try
            {
                string dir = UpdateDir(dataDir);
                string pending = Path.Combine(dir, "pending.json");
                if (!File.Exists(pending)) return;
                string version = "";
                try
                {
                    Dictionary<string, object> d = Json.ParseObject(File.ReadAllText(pending));
                    version = Json.GetString(d, "version", "");
                }
                catch { }
                File.WriteAllText(Path.Combine(dir, "confirmed.flag"),
                    DateTime.UtcNow.ToString("o"), new UTF8Encoding(false));
                File.Delete(pending);
                events.Add("update_applied", "ok", "", "الإصدار " + version);
            }
            catch { }
        }

        // ---------------- --apply-update mode ----------------
        // Runs as a second Jusur.exe process, spawned by the app just
        // before it exits. Waits for the app process to die, swaps the
        // staged binaries in (old ones become *.bak), relaunches, and
        // supervises the first start: no confirmation + process gone =
        // roll back to the .bak files and relaunch the old build.
        public static int ApplyUpdate(string stagingDir, int waitPid)
        {
            string installDir = AppDomain.CurrentDomain.BaseDirectory;
            string dataDir = JusurConfig.DefaultDataDir;
            EventStore events = null;
            try { events = new EventStore(dataDir); } catch { }

            // 1 — wait for the app to exit (its own exe file is locked
            // for writing while it lives; renaming still works, but the
            // hook DLLs must be unloaded everywhere first). The wait
            // RESULT is honored: the old code ignored a timeout and
            // swapped + relaunched anyway, and the new instance then
            // died binding ports the old one still held (2026-12-02
            // 03:21). A still-alive old process aborts the update.
            bool exited = true;
            try
            {
                if (waitPid > 0)
                {
                    Process p = Process.GetProcessById(waitPid);
                    exited = p.WaitForExit(60000);
                }
            }
            catch { exited = true; }   // already gone
            if (!exited)
            {
                if (events != null) events.Add("update_apply_failed", "error", "",
                    "النسخة السابقة لم تُغلق خلال 60 ثانية — أُجهض التحديث قبل أي استبدال");
                return 1;
            }
            Thread.Sleep(600);

            // 2 — read the staged manifest.
            UpdateManifest m = null;
            try
            {
                m = ParseManifest(File.ReadAllText(Path.Combine(stagingDir, "manifest.json")));
            }
            catch { }
            if (m == null)
            {
                if (events != null) events.Add("update_apply_failed", "error", "", "بيان التحديث المرحلي غير صالح");
                return 1;
            }

            // 3 — verify the staged files once more, then swap.
            List<string> swapped = new List<string>();
            string failAt = "";
            foreach (UpdateFileEntry e in m.Files)
            {
                string rel = e.Name.Replace('/', Path.DirectorySeparatorChar);
                string staged = Path.Combine(stagingDir, rel);
                string target = Path.Combine(installDir, rel);
                if (!VerifyFile(staged, e.Sha256)) { failAt = e.Name; break; }
                try
                {
                    Directory.CreateDirectory(Path.GetDirectoryName(target));
                    string bak = target + ".bak";
                    if (File.Exists(bak)) File.Delete(bak);
                    if (File.Exists(target)) File.Move(target, bak);
                    File.Copy(staged, target);
                    swapped.Add(e.Name);
                }
                catch { failAt = e.Name; break; }
            }
            if (failAt.Length > 0)
            {
                // Undo any partial swap from the .bak files.
                foreach (string name in swapped)
                {
                    string rel = name.Replace('/', Path.DirectorySeparatorChar);
                    string target = Path.Combine(installDir, rel);
                    string bak = target + ".bak";
                    try
                    {
                        if (File.Exists(target)) File.Delete(target);
                        if (File.Exists(bak)) File.Move(bak, target);
                    }
                    catch { }
                }
                if (events != null) events.Add("update_apply_failed", "error", "", "تعذّر استبدال الملف: " + failAt);
                Relaunch(installDir);
                return 1;
            }

            // 3b — the proxy ports must be FREE before the relaunch:
            // the exiting instance's listeners can outlive its process
            // object in the OS for a few seconds. (The new engine also
            // retries binding for ~10 s; this wait keeps the swap from
            // racing the release in the first place.)
            int[] ports = UpdatePorts(dataDir);
            if (!WaitForPortsFree(ports, 15000))
            {
                Rollback(installDir, m, events, "منافذ البروكسي ما زالت مشغولة بعد 15 ثانية من إغلاق النسخة السابقة");
                return 1;
            }

            // 4 — mark pending, clear any stale confirmation, relaunch.
            string updDir = UpdateDir(dataDir);
            string flag = Path.Combine(updDir, "confirmed.flag");
            try
            {
                Directory.CreateDirectory(updDir);
                if (File.Exists(flag)) File.Delete(flag);
                File.WriteAllText(Path.Combine(updDir, "pending.json"),
                    "{ \"version\": " + Json.Q(m.Version) + " }", new UTF8Encoding(false));
            }
            catch { }
            Process child = Relaunch(installDir);
            if (child == null)
            {
                Rollback(installDir, m, events, "تعذّر تشغيل النسخة الجديدة");
                return 1;
            }

            // 5 — supervise: confirmed flag, or the child dies
            // unconfirmed, or 45 s pass with the child alive. A child
            // that is alive at the deadline is NOT automatically a
            // success: confirmation is written in the first seconds of
            // Main (long before any wizard can appear), so a child that
            // is alive, unconfirmed AND windowless after 45 s is stuck
            // before its first paint — the exact corpse that then holds
            // the single-instance mutex and makes every later manual
            // launch "do nothing" (owner report, 2026-12-02). Kill it
            // and roll back. A child WITH a window is visibly up (a
            // slow first start — Defender scanning the fresh binary —
            // or the wizard): leave it; its next start confirms.
            DateTime deadline = DateTime.UtcNow.AddSeconds(45);
            while (DateTime.UtcNow < deadline)
            {
                if (File.Exists(flag)) return 0;
                bool alive;
                try { alive = !child.HasExited; }
                catch { alive = false; }
                if (!alive)
                {
                    // Give a just-starting build a last grace moment to
                    // write its confirmation.
                    Thread.Sleep(2000);
                    if (File.Exists(flag)) return 0;
                    Rollback(installDir, m, events, "النسخة الجديدة توقفت قبل تأكيد بدئها");
                    return 1;
                }
                Thread.Sleep(500);
            }
            if (File.Exists(flag)) return 0;
            bool childAlive;
            try { childAlive = !child.HasExited; } catch { childAlive = false; }
            if (!childAlive)
            {
                Rollback(installDir, m, events, "النسخة الجديدة توقفت قبل تأكيد بدئها");
                return 1;
            }
            // One short extra grace for a window to appear, then judge.
            Thread.Sleep(3000);
            if (File.Exists(flag)) return 0;
            bool hasWindow = false;
            try { hasWindow = child.MainWindowHandle != IntPtr.Zero; } catch { }
            if (hasWindow) return 0;
            try { child.Kill(); } catch { }
            Rollback(installDir, m, events, "النسخة الجديدة بقيت 45 ثانية بلا نافذة وبلا تأكيد بدء — أُغلقت ورُجع للسابقة");
            return 1;
        }

        // The ports the new instance will bind, from the saved config
        // (parsed directly — no config-load side effects here).
        private static int[] UpdatePorts(string dataDir)
        {
            try
            {
                string path = Path.Combine(dataDir, "config.json");
                if (!File.Exists(path)) return new int[] { 1080, 808 };
                Dictionary<string, object> d = Json.ParseObject(File.ReadAllText(path));
                return new int[] { Json.GetInt(d, "socksPort", 1080), Json.GetInt(d, "httpPort", 808) };
            }
            catch { return new int[0]; }
        }

        // True when every given loopback port can be bound (i.e. the
        // previous instance fully released it), polling until the
        // deadline. Probe listeners are stopped immediately. Static and
        // selftested.
        public static bool WaitForPortsFree(int[] ports, int timeoutMs)
        {
            if (ports == null || ports.Length == 0) return true;
            System.Diagnostics.Stopwatch sw = System.Diagnostics.Stopwatch.StartNew();
            while (true)
            {
                bool allFree = true;
                foreach (int port in ports)
                {
                    TcpListener probe = null;
                    try
                    {
                        probe = new TcpListener(IPAddress.Loopback, port);
                        probe.Start();
                    }
                    catch { allFree = false; }
                    finally { if (probe != null) { try { probe.Stop(); } catch { } } }
                    if (!allFree) break;
                }
                if (allFree) return true;
                if (sw.ElapsedMilliseconds >= timeoutMs) return false;
                Thread.Sleep(250);
            }
        }

        private static Process Relaunch(string installDir)
        {
            try
            {
                ProcessStartInfo psi = new ProcessStartInfo();
                psi.FileName = Path.Combine(installDir, "Jusur.exe");
                psi.WorkingDirectory = installDir;
                psi.UseShellExecute = false;
                return Process.Start(psi);
            }
            catch { return null; }
        }

        private static void Rollback(string installDir, UpdateManifest m, EventStore events, string why)
        {
            foreach (UpdateFileEntry e in m.Files)
            {
                string rel = e.Name.Replace('/', Path.DirectorySeparatorChar);
                string target = Path.Combine(installDir, rel);
                string bak = target + ".bak";
                try
                {
                    if (File.Exists(bak))
                    {
                        if (File.Exists(target)) File.Delete(target);
                        File.Move(bak, target);
                    }
                }
                catch { }
            }
            try { File.Delete(Path.Combine(UpdateDir(JusurConfig.DefaultDataDir), "pending.json")); } catch { }
            if (events != null) events.Add("update_rolled_back", "error", "", why);
            Relaunch(installDir);
        }
    }

    // The one calm dialog an available update ever produces. Used by
    // both the automatic check (only when an update exists) and the
    // manual «التحديثات» button.
    public sealed class UpdateForm : Form
    {
        private readonly UpdateManifest _manifest;
        private readonly JusurConfig _cfg;
        private readonly AppManager _manager;
        private readonly Action<string> _onReadyToApply;   // arg = staging dir
        private Label _status;
        private Button _applyButton;
        private Button _laterButton;
        private bool _working;

        public UpdateForm(UpdateManifest manifest, JusurConfig cfg, AppManager manager, Action<string> onReadyToApply)
        {
            _manifest = manifest;
            _cfg = cfg;
            _manager = manager;
            _onReadyToApply = onReadyToApply;
            Text = "تحديث جسور";
            RightToLeft = RightToLeft.Yes;
            RightToLeftLayout = true;
            AutoScaleMode = AutoScaleMode.Dpi;
            AutoSize = true;
            AutoSizeMode = AutoSizeMode.GrowAndShrink;
            FormBorderStyle = FormBorderStyle.FixedDialog;
            StartPosition = FormStartPosition.CenterParent;
            MaximizeBox = false;
            MinimizeBox = false;
            Font = UiFonts.Get(10f, FontStyle.Regular);
            BuildLayout();
        }

        private void BuildLayout()
        {
            TableLayoutPanel root = new TableLayoutPanel();
            root.Dock = DockStyle.Fill;
            root.AutoSize = true;
            root.Padding = new Padding(16);
            root.ColumnCount = 1;
            root.RowCount = 4;
            for (int i = 0; i < 4; i++) root.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            Controls.Add(root);

            Label title = new Label();
            title.Text = "يتوفر إصدار جديد من جسور: " + _manifest.Version +
                " (إصدارك الحالي " + JusurVersion.Current + ")";
            title.Font = UiFonts.Get(11f, FontStyle.Bold);
            UiFit.WrapLabel(title, 460);
            root.Controls.Add(title, 0, 0);

            TextBox notes = new TextBox();
            notes.Text = _manifest.Notes ?? "";
            notes.ReadOnly = true;
            notes.Multiline = true;
            notes.ScrollBars = ScrollBars.Vertical;
            notes.Width = 460;
            notes.Height = 110;
            notes.Margin = new Padding(0, 8, 0, 8);
            root.Controls.Add(notes, 0, 1);

            _status = new Label();
            _status.Text = "سيُتحقق من بصمة كل ملف قبل الاستبدال، وتبقى النسخة الحالية محفوظة للرجوع إليها.";
            _status.ForeColor = UiColors.Muted;
            UiFit.WrapLabel(_status, 460);
            root.Controls.Add(_status, 0, 2);

            FlowLayoutPanel buttons = new FlowLayoutPanel();
            buttons.FlowDirection = FlowDirection.RightToLeft;
            buttons.WrapContents = false;
            buttons.AutoSize = true;
            buttons.Dock = DockStyle.Fill;
            buttons.Margin = new Padding(0, 8, 0, 0);
            _applyButton = new Button();
            _applyButton.Text = "حدّث الآن";
            _applyButton.AutoSize = true;
            _applyButton.MinimumSize = new Size(130, 38);
            _applyButton.Margin = new Padding(0, 0, 8, 0);
            _applyButton.BackColor = UiColors.Green;
            _applyButton.ForeColor = Color.White;
            _applyButton.FlatStyle = FlatStyle.Flat;
            _applyButton.Click += delegate { StartUpdate(); };
            UiFit.FitButton(_applyButton);
            buttons.Controls.Add(_applyButton);
            _laterButton = new Button();
            _laterButton.Text = "لاحقاً";
            _laterButton.AutoSize = true;
            _laterButton.MinimumSize = new Size(100, 38);
            _laterButton.Margin = new Padding(0);
            _laterButton.Font = UiFonts.Get(10f, FontStyle.Bold);
            _laterButton.Click += delegate { Close(); };
            UiFit.FitButton(_laterButton);
            buttons.Controls.Add(_laterButton);
            root.Controls.Add(buttons, 0, 3);
        }

        private void StartUpdate()
        {
            if (_working) return;
            // Never swap binaries under a running/hooked WhatsApp.
            if (_manager.AnyLaunchedByJusur())
            {
                _manager.Events.Add("update_blocked_apps_running", "warn", "",
                    "واتساب يعمل عبر جسور — أوقفه أولاً");
                MessageBox.Show("واتساب يعمل عبر جسور الآن. أوقفه من بطاقته في اللوحة أولاً، ثم أعد محاولة التحديث.",
                    "جسور", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }
            _working = true;
            _applyButton.Enabled = false;
            _laterButton.Enabled = false;
            _status.Text = "جارٍ تنزيل التحديث والتحقق من بصماته...";
            string staging = Updater.StagingDir(_cfg.DataDir);
            UpdateManifest m = _manifest;
            EventStore events = _manager.Events;
            Thread t = new Thread(delegate ()
            {
                string err;
                bool ok = Updater.DownloadToStaging(m, staging, out err);
                BeginInvoke((Action)delegate
                {
                    if (!ok)
                    {
                        events.Add("update_download_failed", "warn", "", err);
                        _status.Text = "تعذّر إتمام التنزيل أو التحقق: " + err;
                        _applyButton.Enabled = true;
                        _laterButton.Enabled = true;
                        _working = false;
                        return;
                    }
                    events.Add("update_downloaded", "ok", "", "الإصدار " + m.Version);
                    _status.Text = "اكتمل التنزيل والتحقق. سيُعاد تشغيل جسور الآن لتطبيق التحديث.";
                    if (_onReadyToApply != null) _onReadyToApply(staging);
                    Close();
                });
            }) { IsBackground = true };
            t.Start();
        }
    }
}
