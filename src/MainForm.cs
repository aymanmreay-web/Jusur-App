// Jusur — the dashboard. RTL Arabic, detailed professional layout in the
// approved design language: dark navy header with the brand, a live status
// banner, the 5-step protection pipeline, instant state, apps card, today's
// summary, network/actual-exit panel and a wrapping events grid.
//
// Layout rule (owner defect round 2026-12-02): every composite area is
// built from TableLayoutPanel/FlowLayoutPanel with AutoSize rows — no
// absolute positioning anywhere — so text can never overlap or clip at
// 100%, 125% or 150% display scaling. Long single-line values trim with
// an ellipsis and carry their full text in a tooltip; multi-line values
// wrap and their row grows.
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Threading;
using System.Windows.Forms;

namespace Jusur
{
    public sealed class MainForm : Form
    {
        private readonly AppManager _manager;
        private readonly JusurConfig _cfg;
        private readonly EventStore _events;
        private readonly TrayContext _tray;

        private Label _banner;
        private Label _uptimeLabel;
        private readonly Dictionary<string, Label> _stepDots = new Dictionary<string, Label>();
        private readonly Dictionary<string, Label> _stepTexts = new Dictionary<string, Label>();
        private readonly Dictionary<string, Label> _rows = new Dictionary<string, Label>();
        private Label _betaState, _normalState, _hookState, _engineState;
        private Button _btnLaunchBeta, _btnStopBeta, _btnLaunchNormal, _btnStopNormal;
        private ComboBox _chromeProfiles;
        private Button _btnChromeLaunch, _btnChromeStop;
        private Label _chromeState;
        private System.Collections.Generic.List<string> _chromeDirs = new System.Collections.Generic.List<string>();
        private string _chromeSetStamp = null;
        private bool _chromePopulating;
        private bool _chromeBusy;
        private Label _tileLeaks, _tileCuts, _tileNet, _tileRun;
        private Label _netName, _netWifi, _netGateway, _netTunnelExit, _netDirectExit;
        private DataGridView _grid;
        private System.Windows.Forms.Timer _timer;
        private ToolTip _tips;
        private string _lastGridStamp = "";
        private bool _busy;

        public MainForm(AppManager manager, JusurConfig cfg, EventStore events, TrayContext tray)
        {
            _manager = manager;
            _cfg = cfg;
            _events = events;
            _tray = tray;

            Text = "جسور — Jusur";
            RightToLeft = RightToLeft.Yes;
            RightToLeftLayout = true;
            AutoScaleMode = AutoScaleMode.Dpi;
            StartPosition = FormStartPosition.CenterScreen;
            ClientSize = new Size(1160, 800);
            MinimumSize = new Size(1000, 720);
            BackColor = Color.FromArgb(240, 243, 246);   // sections sit on it as white cards
            Font = UiFonts.Get(10f, FontStyle.Regular);
            try { Icon = new Icon(Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "assets", "icons", "jusur-app.ico")); }
            catch { }

            _tips = new ToolTip();
            BuildLayout();

            FormClosing += delegate (object sender, FormClosingEventArgs e)
            {
                if (!_tray.ExitRequested)
                {
                    e.Cancel = true;
                    Hide();
                }
            };

            _timer = new System.Windows.Forms.Timer();
            _timer.Interval = 1000;
            _timer.Tick += delegate { RefreshView(); };
            _timer.Start();
            RefreshView();

            // Automatic update check, shortly after startup. Quiet by
            // design: it only ever speaks when an update actually
            // exists (see CheckForUpdates).
            Thread autoCheck = new Thread(delegate ()
            {
                Thread.Sleep(8000);
                CheckForUpdates(false);
            }) { IsBackground = true };
            autoCheck.Start();
        }

        // Fetches the update manifest on a background thread. Manual
        // checks report every outcome; the automatic check stays silent
        // unless a newer version exists (one event line either way).
        private void CheckForUpdates(bool manual)
        {
            Thread t = new Thread(delegate ()
            {
                UpdateManifest m = Updater.FetchManifest(10000);
                if (IsDisposed) return;
                BeginInvoke((Action)delegate
                {
                    if (m == null)
                    {
                        _events.Add("update_check_failed", "info", "", "تعذّر الوصول إلى قناة التحديث");
                        if (manual)
                            MessageBox.Show("تعذّر التحقق من التحديثات الآن (لا اتصال بقناة التحديث).",
                                "جسور", MessageBoxButtons.OK, MessageBoxIcon.Information);
                        return;
                    }
                    if (!Updater.IsNewer(m.Version, JusurVersion.Current))
                    {
                        _events.Add("update_check", "info", "", "لا تحديث — الإصدار الحالي " + JusurVersion.Current);
                        if (manual)
                            MessageBox.Show("أنت على أحدث إصدار (" + JusurVersion.Current + ").",
                                "جسور", MessageBoxButtons.OK, MessageBoxIcon.Information);
                        return;
                    }
                    _events.Add("update_available", "info", "", "الإصدار " + m.Version);
                    using (UpdateForm f = new UpdateForm(m, _cfg, _manager,
                        delegate (string staging) { _tray.ExitApplicationForUpdate(staging); }))
                    {
                        f.ShowDialog(this);
                    }
                });
            }) { IsBackground = true };
            t.Start();
        }

        // ---------------- layout ----------------
        private void BuildLayout()
        {
            TableLayoutPanel root = new TableLayoutPanel();
            root.Dock = DockStyle.Fill;
            root.ColumnCount = 1;
            root.RowCount = 8;
            // Every content row sizes to its content; only the events grid
            // absorbs leftover space. Nothing has a fixed height, so scaled
            // fonts grow their rows instead of overflowing them.
            root.RowStyles.Add(new RowStyle(SizeType.AutoSize));   // header
            root.RowStyles.Add(new RowStyle(SizeType.AutoSize));   // banner
            root.RowStyles.Add(new RowStyle(SizeType.AutoSize));   // pipeline
            root.RowStyles.Add(new RowStyle(SizeType.AutoSize));   // middle
            root.RowStyles.Add(new RowStyle(SizeType.AutoSize));   // summary + network
            root.RowStyles.Add(new RowStyle(SizeType.AutoSize));   // chrome
            root.RowStyles.Add(new RowStyle(SizeType.Percent, 100)); // events
            root.RowStyles.Add(new RowStyle(SizeType.AutoSize));   // footer
            Controls.Add(root);

            root.Controls.Add(BuildHeader(), 0, 0);
            _banner = new Label();
            _banner.AutoSize = true;
            _banner.Dock = DockStyle.Fill;
            _banner.Padding = new Padding(6, 9, 6, 9);
            _banner.TextAlign = ContentAlignment.MiddleCenter;
            _banner.Font = UiFonts.Get(11f, FontStyle.Bold);
            _banner.BackColor = UiColors.WarnBg;
            _banner.ForeColor = UiColors.WarnFg;
            _banner.Text = "جارِ التحقق من النفق...";
            root.Controls.Add(_banner, 0, 1);
            root.Controls.Add(BuildPipeline(), 0, 2);
            root.Controls.Add(BuildMiddle(), 0, 3);
            root.Controls.Add(BuildSummaryAndNetwork(), 0, 4);
            root.Controls.Add(BuildChromeCard(), 0, 5);
            root.Controls.Add(BuildEvents(), 0, 6);
            root.Controls.Add(BuildFooter(), 0, 7);
        }

        private Control BuildChromeCard()
        {
            TableLayoutPanel t = new TableLayoutPanel();
            t.Dock = DockStyle.Fill;
            t.AutoSize = true; t.AutoSizeMode = AutoSizeMode.GrowAndShrink;   // 1.0.8: explicit, so AutoSize parent rows honor the real height
            t.ColumnCount = 3;
            t.RowCount = 2;
            t.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            t.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            t.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
            t.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 104));
            t.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 92));
            _chromeProfiles = new ComboBox();
            _chromeProfiles.DropDownStyle = ComboBoxStyle.DropDownList;
            _chromeProfiles.Dock = DockStyle.Fill;
            _chromeProfiles.Margin = new Padding(3, 6, 3, 6);
            _chromeProfiles.Font = UiFonts.Get(10f, FontStyle.Regular);
            _chromeProfiles.SelectedIndexChanged += delegate { OnChromeProfileChosen(); };
            t.Controls.Add(_chromeProfiles, 0, 0);
            _btnChromeLaunch = new Button();
            _btnChromeLaunch.Text = "تشغيل";
            _btnChromeLaunch.Dock = DockStyle.Fill;
            _btnChromeLaunch.MinimumSize = new Size(0, 38);
            _btnChromeLaunch.Margin = new Padding(3, 6, 3, 6);
            _btnChromeLaunch.BackColor = UiColors.Green;
            _btnChromeLaunch.ForeColor = Color.White;
            _btnChromeLaunch.FlatStyle = FlatStyle.Flat;
            _btnChromeLaunch.FlatAppearance.BorderSize = 0;
            _btnChromeLaunch.Font = UiFonts.Get(10f, FontStyle.Bold);
            UiFit.FitButton(_btnChromeLaunch);
            _btnChromeLaunch.Click += delegate { RunChromeLaunch(); };
            t.Controls.Add(_btnChromeLaunch, 1, 0);
            _btnChromeStop = new Button();
            _btnChromeStop.Text = "إيقاف";
            _btnChromeStop.Dock = DockStyle.Fill;
            _btnChromeStop.MinimumSize = new Size(0, 38);
            _btnChromeStop.Margin = new Padding(3, 6, 3, 6);
            _btnChromeStop.FlatStyle = FlatStyle.Flat;
            _btnChromeStop.Font = UiFonts.Get(10f, FontStyle.Bold);
            UiFit.FitButton(_btnChromeStop);
            _btnChromeStop.Click += delegate { RunChromeStop(); };
            t.Controls.Add(_btnChromeStop, 2, 0);
            _chromeState = new Label();
            _chromeState.Text = "—";
            _chromeState.Font = UiFonts.Get(9.5f, FontStyle.Regular);
            _chromeState.ForeColor = UiColors.Muted;
            _chromeState.TextAlign = ContentAlignment.MiddleLeft;
            UiFit.WrapLabel(_chromeState, 0);
            t.Controls.Add(_chromeState, 0, 1);
            t.SetColumnSpan(_chromeState, 3);
            return Section("متصفح كروم المحمي", t);
        }

        private void OnChromeProfileChosen()
        {
            if (_chromePopulating) return;
            int i = _chromeProfiles.SelectedIndex;
            if (i < 0 || i >= _chromeDirs.Count) return;
            _manager.SetChromeProfile(_chromeDirs[i]);
            RefreshView();
        }

        private void RunChromeLaunch()
        {
            if (_chromeBusy) return;
            _chromeBusy = true;
            _btnChromeLaunch.Enabled = false;
            Thread t = new Thread(delegate ()
            {
                string err = "";
                try { err = _manager.LaunchChrome(); }
                catch (Exception ex) { err = ex.Message; }
                BeginInvoke((Action)delegate
                {
                    _chromeBusy = false;
                    if (!string.IsNullOrEmpty(err))
                        MessageBox.Show(err, "جسور", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                    RefreshView();
                });
            }) { IsBackground = true };
            t.Start();
        }

        private void RunChromeStop()
        {
            Thread t = new Thread(delegate ()
            {
                try { _manager.StopChrome(); } catch { }
                BeginInvoke((Action)delegate { RefreshView(); });
            }) { IsBackground = true };
            t.Start();
        }

        private void RefreshChrome(ChromeView cv)
        {
            if (cv == null) return;
            string stamp = "";
            foreach (ChromeProfile p in cv.Profiles) stamp += p.Dir + ";";
            if (stamp != _chromeSetStamp)
            {
                _chromeSetStamp = stamp;
                _chromePopulating = true;
                _chromeProfiles.Items.Clear();
                _chromeDirs = new System.Collections.Generic.List<string>();
                foreach (ChromeProfile p in cv.Profiles)
                {
                    _chromeProfiles.Items.Add(p.Name);
                    _chromeDirs.Add(p.Dir);
                }
                if (_chromeProfiles.Items.Count == 0)
                    _chromeProfiles.Items.Add(cv.State == ChromeStateKind.NotInstalled ? "كروم غير موجود على هذا الجهاز" : "لا بروفايلات كروم");
                _chromePopulating = false;
            }
            int sel = _chromeDirs.IndexOf(cv.SelectedDir);
            if (sel >= 0 && _chromeProfiles.SelectedIndex != sel)
            {
                _chromePopulating = true;
                _chromeProfiles.SelectedIndex = sel;
                _chromePopulating = false;
            }
            _chromeProfiles.Enabled = _chromeDirs.Count > 0;
            _chromeState.Text = cv.StateText
                + "\nيخرج عبر جسور مباشرة — إن توقف المحرك يتعطل اتصاله ولا يتسرب عبر VPN";
            _tips.SetToolTip(_chromeState, cv.StateText);
            _btnChromeLaunch.Enabled = cv.CanLaunch && !_chromeBusy;
            _btnChromeStop.Enabled = cv.CanStop;
        }

        private Control BuildFooter()
        {
            TableLayoutPanel t = new TableLayoutPanel();
            t.Dock = DockStyle.Fill;
            t.AutoSize = true; t.AutoSizeMode = AutoSizeMode.GrowAndShrink;   // 1.0.8: explicit, so AutoSize parent rows honor the real height
            t.ColumnCount = 2;
            t.RowCount = 1;
            t.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 50));
            t.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 50));
            t.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            t.Padding = new Padding(10, 3, 10, 3);
            Label copy = new Label();
            copy.Text = "© م. أيمن مريعي — By Eng. Ayman Mreay · الإصدار " + JusurVersion.Current;
            copy.AutoSize = true;
            copy.Dock = DockStyle.Fill;
            copy.TextAlign = ContentAlignment.MiddleLeft;
            copy.ForeColor = UiColors.Muted;
            t.Controls.Add(copy, 0, 0);
            _uptimeLabel = new Label();
            _uptimeLabel.AutoSize = true;
            _uptimeLabel.Dock = DockStyle.Fill;
            _uptimeLabel.TextAlign = ContentAlignment.MiddleRight;
            _uptimeLabel.ForeColor = UiColors.Muted;
            t.Controls.Add(_uptimeLabel, 1, 0);
            return t;
        }

        private Control BuildHeader()
        {
            TableLayoutPanel t = new TableLayoutPanel();
            t.Dock = DockStyle.Fill;
            t.AutoSize = true; t.AutoSizeMode = AutoSizeMode.GrowAndShrink;   // 1.0.8: explicit, so AutoSize parent rows honor the real height
            t.BackColor = UiColors.Navy;
            t.ColumnCount = 2;
            t.RowCount = 1;
            t.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));      // brand block
            t.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));  // buttons take the rest
            t.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            t.Padding = new Padding(18, 10, 14, 10);

            TableLayoutPanel brandBlock = new TableLayoutPanel();
            brandBlock.AutoSize = true;
            brandBlock.BackColor = UiColors.Navy;
            brandBlock.ColumnCount = 1;
            brandBlock.RowCount = 3;
            brandBlock.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            brandBlock.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            brandBlock.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            brandBlock.Margin = new Padding(0);
            Label brand = new Label();
            brand.Text = "جسور";
            brand.Font = UiFonts.Get(28f, FontStyle.Bold);
            brand.ForeColor = Color.White;
            brand.AutoSize = true;
            brand.Margin = new Padding(0);
            brandBlock.Controls.Add(brand, 0, 0);
            Label tag = new Label();
            tag.Text = "جسور — اتصال آمن، ومسار مباشر";
            tag.Font = UiFonts.Get(11f, FontStyle.Regular);
            tag.ForeColor = UiColors.NavyText;
            tag.AutoSize = true;
            tag.Margin = new Padding(0);
            brandBlock.Controls.Add(tag, 0, 1);
            Label tagEn = new Label();
            tagEn.Text = "Secure Connection. Direct Route";
            tagEn.Font = UiFonts.Get(8f, FontStyle.Regular);
            tagEn.ForeColor = UiColors.NavyText;
            tagEn.AutoSize = true;
            tagEn.Margin = new Padding(0);
            brandBlock.Controls.Add(tagEn, 0, 2);
            t.Controls.Add(brandBlock, 0, 0);

            // The buttons fill whatever width the brand leaves and WRAP
            // to a second row when the window is narrow or the display
            // scaling is large — they can never run past the edge or
            // ride over the brand (owner defect, 2026-12-02).
            FlowLayoutPanel buttons = new FlowLayoutPanel();
            buttons.FlowDirection = FlowDirection.RightToLeft;
            buttons.WrapContents = true;
            buttons.Dock = DockStyle.Fill;
            buttons.BackColor = Color.Transparent;
            buttons.Margin = new Padding(0);
            buttons.Padding = new Padding(0, 8, 0, 8);
            buttons.Controls.Add(HeaderButton("إيقاف آمن", UiColors.Red, delegate { OnSafeExit(); }));
            buttons.Controls.Add(HeaderButton("تصغير", Color.FromArgb(38, 64, 88), delegate { Hide(); }));
            buttons.Controls.Add(HeaderButton("معالج الإعداد", Color.FromArgb(38, 64, 88), delegate { OnWizard(); }));
            buttons.Controls.Add(HeaderButton("التحديثات", Color.FromArgb(38, 64, 88), delegate { CheckForUpdates(true); }));
            buttons.Controls.Add(HeaderButton("الإعدادات", Color.FromArgb(38, 64, 88), delegate { OnSettings(); }));
            buttons.Controls.Add(HeaderButton("تحقق الآن", UiColors.Blue, delegate { OnCheckNow(); }));
            t.Controls.Add(buttons, 1, 0);
            return t;
        }

        private Button HeaderButton(string text, Color bg, EventHandler onClick)
        {
            Button b = new Button();
            b.Text = text;
            b.AutoSize = true;
            // Arabic display fonts (Tajawal/Cairo) draw glyphs beyond
            // the measured em box; at the owner's scaling the old
            // 38px/4px metrics sheared the text top and bottom. The
            // height now carries real air around the glyphs.
            b.MinimumSize = new Size(0, 46);
            b.Padding = new Padding(12, 9, 12, 9);
            b.Margin = new Padding(4);
            b.FlatStyle = FlatStyle.Flat;
            b.FlatAppearance.BorderSize = 0;
            b.BackColor = bg;
            b.ForeColor = Color.White;
            b.Font = UiFonts.Get(10.5f, FontStyle.Bold);
            b.Click += onClick;
            UiFit.FitButton(b);   // «تصغير» rendered as «تصح» in 1.0.5
            return b;
        }

        // A dashboard section: a title row + the content, as ONE
        // TableLayoutPanel on a white card. Sections are deliberately
        // NOT GroupBoxes and contain no Panel wrappers: on .NET
        // Framework a GroupBox/Panel with AutoSize=false reports its
        // DEFAULT size (200x100) as its preferred size, so any AutoSize
        // row measuring it allots ~100px no matter how tall the content
        // really is — the owner's 1.0.2 screenshots show the instant-
        // state rows spilling out of exactly such a capped section
        // (defects B/C, 2026-12-02). A TableLayoutPanel measures its
        // rows recursively and honestly at any DPI. Frames come from
        // CellBorderStyle on the inner grids, never from Panels.
        private Control Section(string title, Control content)
        {
            return SectionImpl(title, content, false);
        }

        // For the events section only: its root row is Percent (a
        // definite height at arrange time), so a Percent content row is
        // correct there — the grid absorbs the leftover space.
        private Control SectionFill(string title, Control content)
        {
            return SectionImpl(title, content, true);
        }

        private Control SectionImpl(string title, Control content, bool fill)
        {
            TableLayoutPanel s = new TableLayoutPanel();
            s.Dock = DockStyle.Fill;
            s.AutoSize = true; s.AutoSizeMode = AutoSizeMode.GrowAndShrink;   // 1.0.8: explicit, so AutoSize parent rows honor the real height
            s.BackColor = Color.White;
            s.ColumnCount = 1;
            s.RowCount = 2;
            s.RowStyles.Add(new RowStyle(SizeType.AutoSize));      // title
            // The content row is AutoSize by default — THE fix for the
            // 1.0.5 dashboard: on real .NET Framework a Percent row
            // measures at ~nothing during preferred-size calculation,
            // so every section under an AutoSize root row was capped at
            // a fraction of its content and TableLayoutPanel clipped
            // the overflow (tiles cut, apps card reduced to two bare
            // color rectangles, instant state showing one row of
            // eight). Mono measures Percent rows by content, which is
            // why sandbox renders never showed it.
            s.RowStyles.Add(fill ? new RowStyle(SizeType.Percent, 100)
                                 : new RowStyle(SizeType.AutoSize));
            s.Margin = new Padding(4);
            s.Padding = new Padding(10, 6, 10, 8);
            Label h = new Label();
            h.Text = title;
            h.Font = UiFonts.Get(10.5f, FontStyle.Bold);
            h.ForeColor = UiColors.Navy;
            h.AutoSize = true;
            h.Dock = DockStyle.Fill;
            h.Margin = new Padding(0, 0, 0, 4);
            s.Controls.Add(h, 0, 0);
            content.Margin = new Padding(0);
            s.Controls.Add(content, 0, 1);
            return s;
        }

        private Control BuildPipeline()
        {
            TableLayoutPanel t = new TableLayoutPanel();
            t.Dock = DockStyle.Fill;
            t.AutoSize = true; t.AutoSizeMode = AutoSizeMode.GrowAndShrink;   // 1.0.8: explicit, so AutoSize parent rows honor the real height
            t.ColumnCount = 5;
            t.RowCount = 1;
            t.CellBorderStyle = TableLayoutPanelCellBorderStyle.Single;
            t.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            for (int i = 0; i < 5; i++) t.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 20));
            string[] keys = { "net", "engine", "tunnel", "lock", "hook" };
            string[] titles = { "١ الشبكة", "٢ محرك جسور", "٣ النفق", "٤ جدار الحماية", "٥ محوّل جسور" };
            for (int i = 0; i < 5; i++)
            {
                TableLayoutPanel inner = new TableLayoutPanel();
                inner.Dock = DockStyle.Fill;
                inner.AutoSize = true; inner.AutoSizeMode = AutoSizeMode.GrowAndShrink;   // 1.0.8: explicit, so AutoSize parent rows honor the real height
                inner.ColumnCount = 1;
                inner.RowCount = 2;
                inner.RowStyles.Add(new RowStyle(SizeType.AutoSize));
                inner.RowStyles.Add(new RowStyle(SizeType.AutoSize));
                inner.Padding = new Padding(6, 4, 6, 4);
                inner.Margin = new Padding(0);

                FlowLayoutPanel head = new FlowLayoutPanel();
                head.AutoSize = true;
                head.WrapContents = false;
                head.Margin = new Padding(0);
                Label dot = new Label();
                dot.Text = "●";
                dot.Font = new Font("Segoe UI", 14f);
                dot.ForeColor = Color.Gray;
                dot.AutoSize = true;
                dot.Margin = new Padding(0, 0, 4, 0);
                head.Controls.Add(dot);
                Label title = new Label();
                title.Text = titles[i];
                title.Font = UiFonts.Get(10.5f, FontStyle.Bold);
                title.AutoSize = true;
                title.Margin = new Padding(0, 2, 0, 0);
                head.Controls.Add(title);
                inner.Controls.Add(head, 0, 0);

                Label state = new Label();
                state.Text = "—";
                state.Font = UiFonts.Get(9.5f, FontStyle.Regular);
                state.ForeColor = UiColors.Muted;
                UiFit.WrapLabel(state, 0);   // wraps; the row grows with the text
                state.Margin = new Padding(0);
                inner.Controls.Add(state, 0, 1);
                _stepDots[keys[i]] = dot;
                _stepTexts[keys[i]] = state;
                t.Controls.Add(inner, i, 0);
            }
            return Section("مسار الحماية", t);
        }

        private Control BuildMiddle()
        {
            TableLayoutPanel t = new TableLayoutPanel();
            t.Dock = DockStyle.Fill;
            t.AutoSize = true; t.AutoSizeMode = AutoSizeMode.GrowAndShrink;   // 1.0.8: explicit, so AutoSize parent rows honor the real height
            t.ColumnCount = 2;
            t.RowCount = 1;
            t.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            t.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 46));
            t.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 54));
            t.Controls.Add(BuildAppsCard(), 0, 0);
            t.Controls.Add(BuildInstantState(), 1, 0);
            return t;
        }

        private Control BuildAppsCard()
        {
            TableLayoutPanel t = new TableLayoutPanel();
            t.Dock = DockStyle.Fill;
            t.AutoSize = true; t.AutoSizeMode = AutoSizeMode.GrowAndShrink;   // 1.0.8: explicit, so AutoSize parent rows honor the real height
            t.ColumnCount = 1;
            t.RowCount = 4;
            for (int i = 0; i < 4; i++) t.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            t.Controls.Add(AppRow("واتساب بيتا", out _betaState, out _btnLaunchBeta, out _btnStopBeta, "beta"), 0, 0);
            t.Controls.Add(AppRow("واتساب العادي", out _normalState, out _btnLaunchNormal, out _btnStopNormal, "normal"), 0, 1);
            t.Controls.Add(SimpleRow("محوّل جسور الداخلي", out _hookState), 0, 2);
            t.Controls.Add(SimpleRow("محرك البروكسي الداخلي", out _engineState), 0, 3);
            return Section("التطبيقات والوسيط", t);
        }

        private Control AppRow(string name, out Label state, out Button launch, out Button stop, string which)
        {
            TableLayoutPanel t = new TableLayoutPanel();
            t.Dock = DockStyle.Fill;
            t.AutoSize = true; t.AutoSizeMode = AutoSizeMode.GrowAndShrink;   // 1.0.8: explicit, so AutoSize parent rows honor the real height
            t.ColumnCount = 4;
            t.RowCount = 1;
            t.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            // Name sizes to its text; the state takes what remains and
            // WRAPS (full text also in a tooltip); the buttons sit in
            // absolute columns fitted to their text. In 1.0.5 the two
            // Percent label columns + the capped section left only the
            // buttons visible — two bare color rectangles, no text.
            t.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
            t.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
            t.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 104));
            t.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 92));
            Label nm = new Label();
            nm.Text = name;
            nm.Font = UiFonts.Get(11f, FontStyle.Bold);
            nm.TextAlign = ContentAlignment.MiddleLeft;
            nm.AutoSize = true;
            nm.Anchor = AnchorStyles.Left | AnchorStyles.Right;
            nm.Padding = new Padding(0, 0, 6, 0);
            t.Controls.Add(nm, 0, 0);
            state = new Label();
            state.Text = "—";
            state.Font = UiFonts.Get(9.5f, FontStyle.Regular);
            state.ForeColor = UiColors.Muted;
            state.TextAlign = ContentAlignment.MiddleLeft;
            UiFit.WrapLabel(state, 300);
            t.Controls.Add(state, 1, 0);
            launch = new Button();
            launch.Text = "تشغيل";
            launch.Dock = DockStyle.Fill;
            launch.MinimumSize = new Size(0, 38);
            launch.Margin = new Padding(3, 6, 3, 6);
            launch.BackColor = UiColors.Green;
            launch.ForeColor = Color.White;
            launch.FlatStyle = FlatStyle.Flat;
            launch.FlatAppearance.BorderSize = 0;
            launch.Font = UiFonts.Get(10f, FontStyle.Bold);
            UiFit.FitButton(launch);
            string w = which;
            launch.Click += delegate { RunLaunch(w); };
            t.Controls.Add(launch, 2, 0);
            stop = new Button();
            stop.Text = "إيقاف";
            stop.Dock = DockStyle.Fill;
            stop.MinimumSize = new Size(0, 38);
            stop.Margin = new Padding(3, 6, 3, 6);
            stop.FlatStyle = FlatStyle.Flat;
            stop.Font = UiFonts.Get(10f, FontStyle.Bold);
            UiFit.FitButton(stop);
            stop.Click += delegate { RunStop(w); };
            t.Controls.Add(stop, 3, 0);
            return t;
        }

        private Control SimpleRow(string name, out Label state)
        {
            TableLayoutPanel t = new TableLayoutPanel();
            t.Dock = DockStyle.Fill;
            t.AutoSize = true; t.AutoSizeMode = AutoSizeMode.GrowAndShrink;   // 1.0.8: explicit, so AutoSize parent rows honor the real height
            t.ColumnCount = 2;
            t.RowCount = 1;
            t.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            t.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
            t.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
            Label nm = new Label();
            nm.Text = name;
            nm.Font = UiFonts.Get(11f, FontStyle.Bold);
            nm.TextAlign = ContentAlignment.MiddleLeft;
            nm.AutoSize = true;
            nm.Anchor = AnchorStyles.Left | AnchorStyles.Right;
            nm.Padding = new Padding(0, 0, 6, 0);
            t.Controls.Add(nm, 0, 0);
            state = new Label();
            state.Text = "—";
            state.Font = UiFonts.Get(9.5f, FontStyle.Regular);
            state.ForeColor = UiColors.Muted;
            state.TextAlign = ContentAlignment.MiddleLeft;
            UiFit.WrapLabel(state, 0);
            t.Controls.Add(state, 1, 0);
            return t;
        }

        private Control BuildInstantState()
        {
            TableLayoutPanel t = new TableLayoutPanel();
            t.Dock = DockStyle.Fill;
            t.AutoSize = true; t.AutoSizeMode = AutoSizeMode.GrowAndShrink;   // 1.0.8: explicit, so AutoSize parent rows honor the real height
            t.ColumnCount = 2;
            t.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 34));
            t.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 66));
            string[,] rows = new string[,]
            {
                { "wifi", "الواي فاي" },
                { "engine", "محرك البروكسي" },
                { "outgoing", "ربط الخروج الحالي" },
                { "dns", "خوادم DNS" },
                { "guard", "الحارس" },
                { "beta", "واتساب بيتا" },
                { "normal", "واتساب العادي" },
                { "tunnel", "الخروج عبر النفق" },
                { "conns", "الاتصالات عبر البروكسي اليوم" }
            };
            t.RowCount = rows.GetLength(0);
            for (int i = 0; i < rows.GetLength(0); i++)
            {
                // One AutoSize row per fact: the row is exactly as tall as
                // its (possibly wrapped) value — rows can never stack.
                t.RowStyles.Add(new RowStyle(SizeType.AutoSize));
                Label k = new Label();
                k.Text = rows[i, 1];
                k.Font = UiFonts.Get(9.5f, FontStyle.Bold);
                k.TextAlign = ContentAlignment.MiddleLeft;
                UiFit.WrapLabel(k, 0);
                k.Padding = new Padding(0, 2, 0, 2);
                t.Controls.Add(k, 0, i);
                Label v = new Label();
                v.Text = "—";
                v.Font = UiFonts.Get(9.5f, FontStyle.Regular);
                v.TextAlign = ContentAlignment.MiddleLeft;
                UiFit.WrapLabel(v, 0);   // wraps to the column width; row grows
                v.Padding = new Padding(0, 2, 0, 2);
                t.Controls.Add(v, 1, i);
                _rows[rows[i, 0]] = v;
            }
            return Section("الحالة اللحظية", t);
        }

        private Control BuildSummaryAndNetwork()
        {
            TableLayoutPanel t = new TableLayoutPanel();
            t.Dock = DockStyle.Fill;
            t.AutoSize = true; t.AutoSizeMode = AutoSizeMode.GrowAndShrink;   // 1.0.8: explicit, so AutoSize parent rows honor the real height
            t.ColumnCount = 2;
            t.RowCount = 1;
            t.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            t.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 52));
            t.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 48));

            TableLayoutPanel tiles = new TableLayoutPanel();
            tiles.Dock = DockStyle.Fill;
            tiles.AutoSize = true; tiles.AutoSizeMode = AutoSizeMode.GrowAndShrink;   // 1.0.8: explicit, so AutoSize parent rows honor the real height
            tiles.ColumnCount = 4;
            tiles.RowCount = 1;
            tiles.CellBorderStyle = TableLayoutPanelCellBorderStyle.Single;
            tiles.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            for (int i = 0; i < 4; i++) tiles.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 25));
            _tileLeaks = Tile(tiles, 0, "تسربات");
            _tileCuts = Tile(tiles, 1, "قطع حماية");
            _tileNet = Tile(tiles, 2, "تغيّرات شبكة");
            _tileRun = Tile(tiles, 3, "أطول تشغيل");
            t.Controls.Add(Section("ملخص أحداث اليوم", tiles), 0, 0);

            TableLayoutPanel nt = new TableLayoutPanel();
            nt.Dock = DockStyle.Fill;
            nt.AutoSize = true; nt.AutoSizeMode = AutoSizeMode.GrowAndShrink;   // 1.0.8: explicit, so AutoSize parent rows honor the real height
            nt.ColumnCount = 2;
            nt.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 36));
            nt.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 64));
            nt.RowCount = 5;
            _netName = NetRow(nt, 0, "اسم الشبكة / المحوّل");
            _netWifi = NetRow(nt, 1, "عنوان الواي فاي");
            _netGateway = NetRow(nt, 2, "البوابة");
            _netTunnelExit = NetRow(nt, 3, "الخروج عبر النفق (ipinfo)");
            _netDirectExit = NetRow(nt, 4, "خروج باقي الجهاز (VPN)");
            t.Controls.Add(Section("الشبكة والخروج الفعلي", nt), 1, 0);
            return t;
        }

        private Label Tile(TableLayoutPanel parent, int col, string caption)
        {
            // The tile IS a table (value row + caption row) placed
            // directly in the tiles grid — no Panel wrapper, whose
            // default-size preferred height clipped the value glyphs
            // in 1.0.2 (defect C). The frame is the grid's cell border.
            TableLayoutPanel inner = new TableLayoutPanel();
            inner.Dock = DockStyle.Fill;
            inner.AutoSize = true; inner.AutoSizeMode = AutoSizeMode.GrowAndShrink;   // 1.0.8: explicit, so AutoSize parent rows honor the real height
            inner.ColumnCount = 1;
            inner.RowCount = 2;
            inner.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            inner.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            inner.Padding = new Padding(8, 6, 8, 6);
            inner.Margin = new Padding(0);
            Label value = new Label();
            value.Text = "0";
            value.Font = UiFonts.Get(17f, FontStyle.Bold);
            value.AutoSize = true;
            value.Dock = DockStyle.Fill;
            value.TextAlign = ContentAlignment.MiddleCenter;
            value.Margin = new Padding(0);
            value.Padding = new Padding(0, 4, 0, 2);   // air above/below the big glyphs (clipped in 1.0.5)
            inner.Controls.Add(value, 0, 0);
            Label cap = new Label();
            cap.Text = caption;
            cap.Font = UiFonts.Get(9.5f, FontStyle.Regular);
            cap.ForeColor = UiColors.Muted;
            cap.AutoSize = true;
            cap.Dock = DockStyle.Fill;
            cap.TextAlign = ContentAlignment.MiddleCenter;
            cap.Margin = new Padding(0);
            cap.Padding = new Padding(0, 0, 0, 4);
            inner.Controls.Add(cap, 0, 1);
            parent.Controls.Add(inner, col, 0);
            return value;
        }

        private Label NetRow(TableLayoutPanel t, int row, string caption)
        {
            t.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            Label k = new Label();
            k.Text = caption;
            k.Font = UiFonts.Get(9.5f, FontStyle.Bold);
            k.TextAlign = ContentAlignment.MiddleLeft;
            UiFit.WrapLabel(k, 0);
            k.Padding = new Padding(0, 2, 0, 2);
            t.Controls.Add(k, 0, row);
            Label v = new Label();
            v.Text = "—";
            v.Font = UiFonts.Get(9.5f, FontStyle.Regular);
            v.TextAlign = ContentAlignment.MiddleLeft;
            UiFit.WrapLabel(v, 0);   // wraps; the row grows
            v.Padding = new Padding(0, 2, 0, 2);
            t.Controls.Add(v, 1, row);
            return v;
        }

        private Control BuildEvents()
        {
            TableLayoutPanel t = new TableLayoutPanel();
            t.Dock = DockStyle.Fill;
            t.ColumnCount = 1;
            t.RowCount = 2;
            // A breath of top padding: in 1.0.2 the grid's column
            // header rode under the GroupBox title chrome and clipped
            // (defect D); the title is its own row now and the grid
            // starts clear of it.
            t.Padding = new Padding(0, 4, 0, 0);
            t.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
            t.RowStyles.Add(new RowStyle(SizeType.AutoSize));

            _grid = new DataGridView();
            _grid.Dock = DockStyle.Fill;
            _grid.ReadOnly = true;
            _grid.AllowUserToAddRows = false;
            _grid.AllowUserToDeleteRows = false;
            _grid.AllowUserToResizeRows = false;
            _grid.RowHeadersVisible = false;
            _grid.SelectionMode = DataGridViewSelectionMode.FullRowSelect;
            _grid.AutoSizeRowsMode = DataGridViewAutoSizeRowsMode.AllCells;
            _grid.Font = UiFonts.Get(9.5f, FontStyle.Regular);
            DataGridViewTextBoxColumn cTime = new DataGridViewTextBoxColumn();
            cTime.HeaderText = "الوقت";
            cTime.Width = 92;
            _grid.Columns.Add(cTime);
            DataGridViewTextBoxColumn cMsg = new DataGridViewTextBoxColumn();
            cMsg.HeaderText = "الحدث";
            cMsg.AutoSizeMode = DataGridViewAutoSizeColumnMode.Fill;
            cMsg.DefaultCellStyle.WrapMode = DataGridViewTriState.True;
            _grid.Columns.Add(cMsg);
            t.Controls.Add(_grid, 0, 0);

            FlowLayoutPanel buttons = new FlowLayoutPanel();
            buttons.Dock = DockStyle.Fill;
            buttons.AutoSize = true;
            buttons.FlowDirection = FlowDirection.RightToLeft;
            Button csv = new Button();
            csv.Text = "تصدير CSV";
            csv.AutoSize = true;
            csv.MinimumSize = new Size(0, 32);
            csv.Font = UiFonts.Get(10f, FontStyle.Regular);
            csv.Click += delegate { OnExportCsv(); };
            UiFit.FitButton(csv);
            buttons.Controls.Add(csv);
            Button html = new Button();
            html.Text = "عرض التقرير";
            html.AutoSize = true;
            html.MinimumSize = new Size(0, 32);
            html.Font = UiFonts.Get(10f, FontStyle.Regular);
            html.Click += delegate { OnExportHtml(); };
            UiFit.FitButton(html);
            buttons.Controls.Add(html);
            Button folder = new Button();
            folder.Text = "مجلد البيانات";
            folder.AutoSize = true;
            folder.MinimumSize = new Size(0, 32);
            folder.Font = UiFonts.Get(10f, FontStyle.Regular);
            folder.Click += delegate
            {
                try { Process.Start("explorer.exe", "\"" + _cfg.DataDir + "\""); } catch { }
            };
            UiFit.FitButton(folder);
            buttons.Controls.Add(folder);
            t.Controls.Add(buttons, 0, 1);
            return SectionFill("الأحداث والاتصالات", t);
        }

        // ---------------- actions ----------------
        private void RunLaunch(string which)
        {
            if (_busy) return;
            _busy = true;
            SetLaunchButtonsEnabled(false);
            Thread t = new Thread(delegate ()
            {
                string err = "";
                try { err = _manager.LaunchApp(which); }
                catch (Exception ex) { err = ex.Message; }
                BeginInvoke((Action)delegate
                {
                    _busy = false;
                    SetLaunchButtonsEnabled(true);
                    if (!string.IsNullOrEmpty(err))
                        MessageBox.Show(err, "جسور", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                    RefreshView();
                });
            }) { IsBackground = true };
            t.Start();
        }

        private void RunStop(string which)
        {
            Thread t = new Thread(delegate ()
            {
                try { _manager.StopApp(which); } catch { }
                BeginInvoke((Action)delegate { RefreshView(); });
            }) { IsBackground = true };
            t.Start();
        }

        private void SetLaunchButtonsEnabled(bool on)
        {
            _btnLaunchBeta.Enabled = on;
            _btnLaunchNormal.Enabled = on;
            _btnStopBeta.Enabled = on;
            _btnStopNormal.Enabled = on;
        }

        private void OnCheckNow()
        {
            Thread t = new Thread(delegate ()
            {
                try { _manager.CheckTunnelNow(); } catch { }
                BeginInvoke((Action)delegate { RefreshView(); });
            }) { IsBackground = true };
            t.Start();
        }

        private void OnSettings()
        {
            using (SettingsForm f = new SettingsForm(_cfg, _manager))
            {
                f.ShowDialog(this);
            }
            RefreshView();
        }

        private void OnWizard()
        {
            using (WizardForm f = new WizardForm(_cfg, _manager))
            {
                f.ShowDialog(this);
            }
            RefreshView();
        }

        private void OnSafeExit()
        {
            using (SafeExitForm f = new SafeExitForm())
            {
                f.ShowDialog(this);
                if (f.Confirmed) _tray.ExitApplication(f.RemoveLocks);
            }
        }

        private void OnExportCsv()
        {
            using (SaveFileDialog dlg = new SaveFileDialog())
            {
                dlg.Filter = "CSV (*.csv)|*.csv";
                dlg.FileName = "jusur-events-" + DateTime.Now.ToString("yyyyMMdd") + ".csv";
                if (dlg.ShowDialog(this) == DialogResult.OK)
                {
                    try { Reports.ExportCsv(dlg.FileName, _events.AllToday()); }
                    catch (Exception ex) { MessageBox.Show(ex.Message, "جسور", MessageBoxButtons.OK, MessageBoxIcon.Error); }
                }
            }
        }

        private void OnExportHtml()
        {
            using (SaveFileDialog dlg = new SaveFileDialog())
            {
                dlg.Filter = "HTML (*.html)|*.html";
                dlg.FileName = "jusur-report-" + DateTime.Now.ToString("yyyyMMdd") + ".html";
                if (dlg.ShowDialog(this) == DialogResult.OK)
                {
                    try
                    {
                        Reports.ExportHtml(dlg.FileName, _cfg, _manager.GetView(), _events.AllToday());
                        Process.Start(dlg.FileName);
                    }
                    catch (Exception ex) { MessageBox.Show(ex.Message, "جسور", MessageBoxButtons.OK, MessageBoxIcon.Error); }
                }
            }
        }

        // ---------------- refresh ----------------
        private void RefreshView()
        {
            if (IsDisposed) return;
            ManagerView v;
            try { v = _manager.GetView(); }
            catch { return; }

            // Banner
            if (v.LastTunnel == null)
            {
                _banner.Text = "جارِ التحقق من النفق — لم يجرَ أول تحقق بعد · الحارس يعمل وواتساب محمي بالقفل";
                _banner.BackColor = UiColors.WarnBg; _banner.ForeColor = UiColors.WarnFg;
                _tray.SetState(TrayState.Wait);
            }
            else if (v.LastTunnel.Ok)
            {
                _banner.Text = "النفق يعمل — الخروج " + v.LastTunnel.Country + " (" + v.LastTunnel.Ip + ") عبر جسور";
                _banner.BackColor = UiColors.OkBg; _banner.ForeColor = UiColors.OkFg;
                _tray.SetState(TrayState.Ok);
            }
            else if (v.LastTunnel.RateLimited)
            {
                // Amber, not red: the tunnel carried the check end-to-end;
                // the verification service is simply busy right now.
                _banner.Text = "النفق يعمل — التحقق من الخروج مؤجّل: " + v.LastTunnel.Error;
                _banner.BackColor = UiColors.WarnBg; _banner.ForeColor = UiColors.WarnFg;
                _tray.SetState(TrayState.Wait);
            }
            else
            {
                _banner.Text = "تنبيه: فحص النفق غير ناجح — " + v.LastTunnel.Error;
                _banner.BackColor = UiColors.ErrBg; _banner.ForeColor = UiColors.ErrFg;
                _tray.SetState(TrayState.Fault);
            }
            _tips.SetToolTip(_banner, _banner.Text);

            // Pipeline
            foreach (PipelineStep s in v.Steps)
            {
                Label dot, txt;
                if (_stepDots.TryGetValue(s.Key, out dot)) dot.ForeColor = StepColor(s.State);
                if (_stepTexts.TryGetValue(s.Key, out txt))
                {
                    txt.Text = s.Text;
                    _tips.SetToolTip(txt, s.Text);
                }
            }

            // Apps
            _betaState.Text = v.Beta.StateText + VersionSuffix(v.Beta) + HookSuffix(v.Beta);
            _normalState.Text = v.Normal.StateText + VersionSuffix(v.Normal) + HookSuffix(v.Normal);
            _tips.SetToolTip(_betaState, _betaState.Text);
            _tips.SetToolTip(_normalState, _normalState.Text);
            _hookState.Text = v.HookText;
            _engineState.Text = v.EngineText;
            _tips.SetToolTip(_hookState, _hookState.Text);
            _tips.SetToolTip(_engineState, _engineState.Text);
            if (!_busy)
            {
                _btnLaunchBeta.Enabled = v.Beta.Installed && !v.Beta.LaunchedByJusur;
                _btnStopBeta.Enabled = v.Beta.LaunchedByJusur || v.Beta.State == AppStateKind.OpenOutside || v.Beta.State == AppStateKind.BackgroundRemnant;
                _btnLaunchNormal.Enabled = v.Normal.Installed && !v.Normal.LaunchedByJusur;
                _btnStopNormal.Enabled = v.Normal.LaunchedByJusur || v.Normal.State == AppStateKind.OpenOutside || v.Normal.State == AppStateKind.BackgroundRemnant;
            }

            // Chrome card
            RefreshChrome(v.Chrome);

            // Instant state — full text rides in a tooltip as well as the
            // (wrapping) label, so nothing is ever lost to trimming.
            SetRow("wifi", v.WifiText);
            SetRow("engine", v.EngineText);
            SetRow("outgoing", v.OutgoingText);
            SetRow("dns", v.DnsText);
            SetRow("guard", v.GuardText);
            SetRow("beta", v.Beta.StateText);
            SetRow("normal", v.Normal.StateText);
            SetRow("tunnel", v.LastTunnelUtc == DateTime.MinValue ? "لم يجرَ أول تحقق بعد"
                : v.TunnelText + " — " + AgeText(v.LastTunnelUtc));
            SetRow("conns", v.TodayConnections + " اتصال · " + Reports.FormatBytes(v.TodayBytes));

            // Summary
            _tileLeaks.Text = v.Summary.Leaks.ToString();
            _tileCuts.Text = v.Summary.Cuts.ToString();
            _tileNet.Text = v.Summary.NetworkChanges.ToString();
            _tileRun.Text = Reports.FormatDuration(v.Summary.LongestRunSec);

            // Network panel
            NetworkState net = _manager.Net;
            SetNet(_netName, string.IsNullOrEmpty(net.AdapterName) ? "—" : net.AdapterName);
            SetNet(_netWifi, string.IsNullOrEmpty(net.WifiIp) ? "—" : net.WifiIp);
            SetNet(_netGateway, string.IsNullOrEmpty(net.Gateway) ? "—" : net.Gateway);
            SetNet(_netTunnelExit, v.LastTunnel == null ? "—" : (v.LastTunnel.Ip + " (" + v.LastTunnel.Country + ")"));
            SetNet(_netDirectExit, v.LastDirectExit == null || !v.LastDirectExit.Ok ? "غير متاح"
                : (v.LastDirectExit.Ip + " (" + v.LastDirectExit.Country + ")"));

            // Events grid (rebuild only when something changed)
            List<JusurEvent> recent = _events.Recent(150);
            string stamp = recent.Count + "|" + (recent.Count > 0 ? recent[0].TsUtc.Ticks.ToString() : "");
            if (stamp != _lastGridStamp)
            {
                _lastGridStamp = stamp;
                _grid.Rows.Clear();
                foreach (JusurEvent e in recent)
                {
                    string msg = e.Message;
                    if (!string.IsNullOrEmpty(e.Detail)) msg += " — " + e.Detail;
                    int idx = _grid.Rows.Add(e.TsUtc.ToLocalTime().ToString("HH:mm:ss"), msg);
                    if (e.Level == "error") _grid.Rows[idx].DefaultCellStyle.ForeColor = UiColors.ErrFg;
                    else if (e.Level == "warn") _grid.Rows[idx].DefaultCellStyle.ForeColor = UiColors.WarnFg;
                    else if (e.Level == "ok") _grid.Rows[idx].DefaultCellStyle.ForeColor = UiColors.OkFg;
                }
            }

            _uptimeLabel.Text = "آخر فحص: " + (v.LastTunnelUtc == DateTime.MinValue ? "—" : AgeText(v.LastTunnelUtc));
        }

        private void SetRow(string key, string text)
        {
            Label v;
            if (_rows.TryGetValue(key, out v))
            {
                v.Text = text;
                _tips.SetToolTip(v, text);
            }
        }

        private void SetNet(Label label, string text)
        {
            label.Text = text;
            _tips.SetToolTip(label, text);
        }

        private static string HookSuffix(AppView a)
        {
            return a.LaunchedByJusur && a.HookedCount > 0 ? " · محقون: " + a.HookedCount : "";
        }

        private static string VersionSuffix(AppView a)
        {
            return a.Installed && !string.IsNullOrEmpty(a.Version) ? " — الإصدار " + a.Version : "";
        }

        private static Color StepColor(StepState s)
        {
            switch (s)
            {
                case StepState.Ok: return UiColors.Green;
                case StepState.Working: return UiColors.Amber;
                case StepState.Fault: return UiColors.Red;
                default: return Color.Gray;
            }
        }

        public static string AgeText(DateTime utc)
        {
            TimeSpan age = DateTime.UtcNow - utc;
            if (age.TotalSeconds < 5) return "الآن";
            if (age.TotalSeconds < 60) return "قبل " + (int)age.TotalSeconds + " ثانية";
            if (age.TotalMinutes < 60) return "قبل " + (int)age.TotalMinutes + " دقيقة";
            return "قبل " + (int)age.TotalHours + " ساعة";
        }
    }
}
