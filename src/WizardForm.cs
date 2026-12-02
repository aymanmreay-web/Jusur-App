// Jusur — first-run wizard. Every step is a REAL check against the live
// system (admin, data-dir ACL, proxy password, engine, proxy authentication
// handshake, firewall rules read-back, hook deployment, tunnel exit). A
// step shows ✓ only when the check itself passed.
using System;
using System.Drawing;
using System.Security.Principal;
using System.Threading;
using System.Windows.Forms;

namespace Jusur
{
    public sealed class WizardForm : Form
    {
        private readonly JusurConfig _cfg;
        private readonly AppManager _manager;
        private Label[] _stepGlyphs;
        private Label[] _stepDetails;
        private TextBox _password;
        private Button _runButton;
        private Button _finishButton;
        private bool[] _results = new bool[8];
        private bool _running;

        private static readonly string[] StepNames = new string[]
        {
            "صلاحيات المسؤول",
            "مجلد البيانات وصلاحياته",
            "كلمة سر البروكسي",
            "محرك البروكسي يعمل",
            "مصادقة البروكسي (مصافحة حقيقية)",
            "قواعد جدار الحماية",
            "نشر محوّل جسور",
            "فحص النفق والخروج"
        };

        public WizardForm(JusurConfig cfg, AppManager manager)
        {
            _cfg = cfg;
            _manager = manager;
            Text = "معالج إعداد جسور";
            RightToLeft = RightToLeft.Yes;
            RightToLeftLayout = true;
            AutoScaleMode = AutoScaleMode.Dpi;
            FormBorderStyle = FormBorderStyle.FixedDialog;
            StartPosition = FormStartPosition.CenterParent;
            MaximizeBox = false;
            MinimizeBox = false;
            ClientSize = new Size(680, 640);
            MinimumSize = new Size(660, 560);
            Font = UiFonts.Get(10f, FontStyle.Regular);
            BuildLayout();
        }

        private void BuildLayout()
        {
            TableLayoutPanel root = new TableLayoutPanel();
            root.Dock = DockStyle.Fill;
            root.Padding = new Padding(16);
            root.ColumnCount = 1;
            root.RowCount = 5;
            root.RowStyles.Add(new RowStyle(SizeType.AutoSize));     // intro
            root.RowStyles.Add(new RowStyle(SizeType.Percent, 100)); // steps
            root.RowStyles.Add(new RowStyle(SizeType.AutoSize));     // password label
            root.RowStyles.Add(new RowStyle(SizeType.AutoSize));     // password row
            root.RowStyles.Add(new RowStyle(SizeType.AutoSize));     // buttons
            Controls.Add(root);

            Label intro = new Label();
            intro.Text = "يتحقق المعالج من كل طبقة فعلياً قبل اعتمادها. لن يُعلَّم أي بند بنجاح ما لم ينجح فحصه الحقيقي.";
            // Anchored wrap (UiFit recipe): the old AutoSize + Dock=Fill
            // + MaximumSize measured the label at its single-line
            // preferred width (~1050px) and it overflowed the dialog's
            // left edge unwrapped on the owner's machine.
            UiFit.WrapLabel(intro, 640);
            root.Controls.Add(intro, 0, 0);

            // The steps are a table grid, NOT a ListView: fixed ListView
            // columns overflowed off the dialog's edge on the owner's
            // machine. The grid sits in a scrolling panel, docked to
            // the top at its preferred height — in 1.0.5 it filled a
            // fixed-height row and rows 5–8 were clipped with no way to
            // reach them. Name and detail share the width 40/60 so the
            // detail no longer starves and wraps mid-word («المسؤ/ول»).
            Panel stepsHost = new Panel();
            stepsHost.Dock = DockStyle.Fill;
            stepsHost.AutoScroll = true;
            stepsHost.Margin = new Padding(0);
            TableLayoutPanel steps = new TableLayoutPanel();
            steps.Dock = DockStyle.Top;
            steps.AutoSize = true;
            steps.ColumnCount = 3;
            steps.RowCount = StepNames.Length;
            steps.CellBorderStyle = TableLayoutPanelCellBorderStyle.Single;
            steps.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 40));
            steps.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 40));
            steps.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 60));
            _stepGlyphs = new Label[StepNames.Length];
            _stepDetails = new Label[StepNames.Length];
            for (int i = 0; i < StepNames.Length; i++)
            {
                steps.RowStyles.Add(new RowStyle(SizeType.AutoSize));
                Label glyph = new Label();
                glyph.Text = "—";
                glyph.AutoSize = true;
                glyph.Dock = DockStyle.Fill;
                glyph.TextAlign = ContentAlignment.MiddleCenter;
                glyph.Font = UiFonts.Get(12f, FontStyle.Bold);
                glyph.Padding = new Padding(0, 5, 0, 5);
                steps.Controls.Add(glyph, 0, i);
                Label name = new Label();
                name.Text = StepNames[i];
                name.TextAlign = ContentAlignment.MiddleLeft;
                name.Font = UiFonts.Get(10f, FontStyle.Bold);
                name.Padding = new Padding(4, 5, 4, 5);
                UiFit.WrapLabel(name, 0);
                steps.Controls.Add(name, 1, i);
                Label detail = new Label();
                detail.Text = "";
                detail.TextAlign = ContentAlignment.MiddleLeft;
                detail.Padding = new Padding(4, 5, 4, 5);
                UiFit.WrapLabel(detail, 0);   // wraps at word boundaries; row grows
                steps.Controls.Add(detail, 2, i);
                _stepGlyphs[i] = glyph;
                _stepDetails[i] = detail;
            }
            stepsHost.Controls.Add(steps);
            root.Controls.Add(stepsHost, 0, 1);

            Label pwLabel = new Label();
            pwLabel.Text = "كلمة سر البروكسي (اتركها فارغة لتُولَّد تلقائياً وتُعرض هنا):";
            UiFit.WrapLabel(pwLabel, 640);
            pwLabel.Padding = new Padding(0, 8, 0, 4);
            root.Controls.Add(pwLabel, 0, 2);

            TableLayoutPanel pwRow = new TableLayoutPanel();
            pwRow.Dock = DockStyle.Fill;
            pwRow.AutoSize = true;
            pwRow.ColumnCount = 2;
            pwRow.RowCount = 1;
            pwRow.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            pwRow.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
            pwRow.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
            pwRow.Margin = new Padding(0);
            _password = new TextBox();
            _password.Dock = DockStyle.Fill;
            _password.MinimumSize = new Size(260, 0);
            _password.Margin = new Padding(0, 2, 6, 2);
            pwRow.Controls.Add(_password, 0, 0);
            Button gen = new Button();
            gen.Text = "توليد";
            gen.AutoSize = true;
            gen.MinimumSize = new Size(84, 30);
            gen.Margin = new Padding(0);
            gen.Font = UiFonts.Get(10f, FontStyle.Regular);
            gen.Click += delegate { _password.Text = GeneratePassword(); };
            UiFit.FitButton(gen);
            pwRow.Controls.Add(gen, 1, 0);
            root.Controls.Add(pwRow, 0, 3);

            FlowLayoutPanel buttons = new FlowLayoutPanel();
            buttons.FlowDirection = FlowDirection.RightToLeft;
            buttons.WrapContents = false;
            buttons.AutoSize = true;
            buttons.Dock = DockStyle.Fill;
            buttons.Padding = new Padding(0, 10, 0, 0);
            buttons.Margin = new Padding(0);
            _runButton = new Button();
            _runButton.Text = "تشغيل الفحص";
            _runButton.AutoSize = true;
            _runButton.MinimumSize = new Size(150, 40);
            _runButton.Margin = new Padding(0, 0, 8, 0);
            _runButton.BackColor = UiColors.Blue;
            _runButton.ForeColor = Color.White;
            _runButton.FlatStyle = FlatStyle.Flat;
            _runButton.Click += delegate { RunChecks(); };
            UiFit.FitButton(_runButton);
            buttons.Controls.Add(_runButton);

            _finishButton = new Button();
            _finishButton.Text = "إنهاء الإعداد";
            _finishButton.AutoSize = true;
            _finishButton.MinimumSize = new Size(150, 40);
            _finishButton.Margin = new Padding(0, 0, 8, 0);
            _finishButton.BackColor = UiColors.Green;
            _finishButton.ForeColor = Color.White;
            _finishButton.FlatStyle = FlatStyle.Flat;
            _finishButton.Enabled = false;
            _finishButton.Click += delegate { Finish(); };
            UiFit.FitButton(_finishButton);
            buttons.Controls.Add(_finishButton);

            Button close = new Button();
            close.Text = "إغلاق";
            close.AutoSize = true;
            close.MinimumSize = new Size(100, 40);
            close.Margin = new Padding(0);
            close.Font = UiFonts.Get(10f, FontStyle.Bold);
            close.Click += delegate { Close(); };
            UiFit.FitButton(close);
            buttons.Controls.Add(close);
            root.Controls.Add(buttons, 0, 4);
        }

        private static string GeneratePassword()
        {
            const string chars = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789";
            Random rng = new Random();
            char[] buf = new char[16];
            for (int i = 0; i < buf.Length; i++) buf[i] = chars[rng.Next(chars.Length)];
            return new string(buf);
        }

        private void RefreshFinish()
        {
            bool all = true;
            foreach (bool b in _results) if (!b) all = false;
            _finishButton.Enabled = all && !_running;
        }

        private void SetStep(int idx, bool ok, string detail)
        {
            if (InvokeRequired)
            {
                BeginInvoke((Action)delegate { SetStep(idx, ok, detail); });
                return;
            }
            _results[idx] = ok;
            _stepGlyphs[idx].Text = ok ? "✓" : "✕";
            _stepGlyphs[idx].ForeColor = ok ? UiColors.OkFg : UiColors.ErrFg;
            _stepDetails[idx].Text = detail ?? "";
            RefreshFinish();
        }

        // Amber middle state: the layer itself works, but an outside
        // service deferred the final confirmation. Counts as satisfied so
        // the wizard is not failed by someone else's busy service.
        private void SetStepWarn(int idx, string detail)
        {
            if (InvokeRequired)
            {
                BeginInvoke((Action)delegate { SetStepWarn(idx, detail); });
                return;
            }
            _results[idx] = true;
            _stepGlyphs[idx].Text = "!";
            _stepGlyphs[idx].ForeColor = UiColors.WarnFg;
            _stepDetails[idx].Text = detail ?? "";
            RefreshFinish();
        }

        private void RunChecks()
        {
            if (_running) return;
            _running = true;
            _runButton.Enabled = false;
            _finishButton.Enabled = false;
            for (int i = 0; i < _results.Length; i++) _results[i] = false;
            string passwordInput = _password.Text;
            Thread t = new Thread(delegate ()
            {
                try { RunChecksWorker(passwordInput); }
                finally
                {
                    _running = false;
                    BeginInvoke((Action)delegate
                    {
                        _runButton.Enabled = true;
                        bool all = true;
                        foreach (bool b in _results) if (!b) all = false;
                        _finishButton.Enabled = all;
                    });
                }
            }) { IsBackground = true };
            t.Start();
        }

        private void RunChecksWorker(string passwordInput)
        {
            // 1 — admin
            bool admin = false;
            try
            {
                WindowsPrincipal p = new WindowsPrincipal(WindowsIdentity.GetCurrent());
                admin = p.IsInRole(WindowsBuiltInRole.Administrator);
            }
            catch { }
            SetStep(0, admin, admin ? "يعمل بصلاحيات المسؤول" : "التطبيق لا يعمل كمسؤول");

            // 2 — data dir + ACL
            string aclErr;
            bool acl = AclHelper.SetDataDirAcl(_cfg.DataDir, out aclErr) && AclHelper.CheckDataDirAcl(_cfg.DataDir);
            SetStep(1, acl, acl ? _cfg.DataDir : aclErr);

            // 3 — proxy password
            try
            {
                string pw = string.IsNullOrEmpty(passwordInput) ? GeneratePassword() : passwordInput;
                if (string.IsNullOrEmpty(passwordInput))
                {
                    BeginInvoke((Action)delegate { _password.Text = pw; });
                }
                _cfg.SetProxyPassword(pw);
                _cfg.Save();
                bool roundTrip = _cfg.GetProxyPassword() == pw;
                SetStep(2, roundTrip, roundTrip ? "محفوظة مشفّرة (DPAPI) على هذا الجهاز" : "فشل التحقق من الحفظ");
                if (!roundTrip) return;
            }
            catch (Exception ex) { SetStep(2, false, ex.Message); return; }

            // 4 — engine running (restart so it picks up the new password)
            _manager.ApplyConfigChanges();
            bool eng = _manager.Engine.IsRunning;
            SetStep(3, eng, eng ? "يستمع على " + _cfg.SocksPort + "/" + _cfg.HttpPort : _manager.Engine.LastError);

            // 5 — real authentication handshake against our own engine
            string authErr = TunnelChecker.TestProxyAuth(_cfg);
            SetStep(4, authErr.Length == 0, authErr.Length == 0 ? "قبل المحرك بيانات الاعتماد" : authErr);

            // 6 — firewall rules, verified by reading them back
            string fwErr;
            bool fw = _manager.Firewall.ApplyProxyInboundBlock(out fwErr) && _manager.Firewall.VerifyInboundBlock();
            string fwDetail = fw ? "قاعدة حظر الوارد مؤكدة" : fwErr;
            if (fw && _cfg.LockEnabled)
            {
                WaPackage beta = Packages.Find("beta");
                WaPackage normal = Packages.Find("normal");
                if (beta == null && normal == null)
                {
                    fwDetail += " — واتساب غير مثبّت: سيُقفل عند أول تشغيل";
                }
                else
                {
                    System.Collections.Generic.List<System.Net.IPAddress> allowed =
                        new System.Collections.Generic.List<System.Net.IPAddress> { System.Net.IPAddress.Loopback };
                    if (beta != null)
                    {
                        string e2;
                        bool okB = _manager.Firewall.ApplyPackageLock(beta, allowed, out e2) && _manager.Firewall.VerifyPackageLock(beta);
                        if (!okB) { fw = false; fwDetail = "قفل بيتا: " + e2; }
                    }
                    if (fw && normal != null)
                    {
                        string e3;
                        bool okN = _manager.Firewall.ApplyPackageLock(normal, allowed, out e3) && _manager.Firewall.VerifyPackageLock(normal);
                        if (!okN) { fw = false; fwDetail = "قفل العادي: " + e3; }
                    }
                    if (fw) fwDetail = "أقفال الحزم مؤكدة بالقراءة الراجعة";
                }
            }
            SetStep(5, fw, fwDetail);

            // 7 — hook deployment
            bool hook = _manager.Hooks.Deploy();
            SetStep(6, hook, hook ? "المكتبتان وملف الإعداد في " + _manager.Hooks.HookDir : _manager.Hooks.LastError);

            // 8 — tunnel
            TunnelResult tr = _manager.CheckTunnelNow();
            if (tr.Ok) SetStep(7, true, "الخروج " + tr.Country + " — " + tr.Ip);
            else if (tr.RateLimited) SetStepWarn(7, "النفق يعمل — التحقق من الخروج مؤجّل لازدحام الخدمة");
            else SetStep(7, false, tr.Error);
        }

        private void Finish()
        {
            _cfg.FirstRunCompleted = true;
            try { _cfg.Save(); } catch { }
            _manager.Events.Add("wizard_completed", "ok", "", "");
            Close();
        }
    }
}
