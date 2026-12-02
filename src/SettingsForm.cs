// Jusur — settings dialog. Saving validates, writes the config atomically,
// and applies changes (engine restart, hook redeploy, lock rebuild).
//
// Layout rules (owner defect round 2026-12-02): numeric fields are plain
// TextBoxes — a NumericUpDown's spinner is torn apart by WinForms RTL
// mirroring on real Windows — validated as Latin digits through
// IntField.Check, with every problem reported in an inline label (no
// message boxes). Every row is AutoSize; check boxes sit one per row
// with their full text on the box itself, so nothing can overlap or
// clip at 100%, 125% or 150% display scaling.
using System;
using System.Drawing;
using System.Globalization;
using System.Windows.Forms;

namespace Jusur
{
    public sealed class SettingsForm : Form
    {
        private readonly JusurConfig _cfg;
        private readonly AppManager _manager;

        private TextBox _socksPort, _httpPort, _interval, _grace;
        private TextBox _country, _wifiName, _proxyUser, _password;
        private CheckBox _allowPrivate, _cutUnverified, _lockEnabled, _hookEnabled;
        private Label _feedback;
        private Button _saveButton;
        private System.Windows.Forms.Timer _closeTimer;

        public SettingsForm(JusurConfig cfg, AppManager manager)
        {
            _cfg = cfg;
            _manager = manager;
            Text = "إعدادات جسور";
            RightToLeft = RightToLeft.Yes;
            RightToLeftLayout = true;
            AutoScaleMode = AutoScaleMode.Dpi;
            FormBorderStyle = FormBorderStyle.FixedDialog;
            StartPosition = FormStartPosition.CenterParent;
            MaximizeBox = false;
            MinimizeBox = false;
            ClientSize = new Size(640, 680);
            MinimumSize = new Size(600, 560);
            Font = UiFonts.Get(10f, FontStyle.Regular);
            BuildLayout();
            LoadValues();
        }

        private void BuildLayout()
        {
            // Root: a scrolling fields area + a PINNED footer. In 1.0.5
            // everything (buttons included) lived inside the single
            // AutoScroll table, so «حفظ وتطبيق» sat half off the bottom
            // edge of the dialog.
            TableLayoutPanel root = new TableLayoutPanel();
            root.Dock = DockStyle.Fill;
            root.ColumnCount = 1;
            root.RowCount = 2;
            root.RowStyles.Add(new RowStyle(SizeType.Percent, 100));  // fields (scrolls)
            root.RowStyles.Add(new RowStyle(SizeType.AutoSize));      // footer (pinned)
            Controls.Add(root);

            TableLayoutPanel t = new TableLayoutPanel();
            t.Dock = DockStyle.Fill;
            t.AutoScroll = true;   // overflow scrolls; it never overlaps
            t.ColumnCount = 2;
            t.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 300));
            t.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
            t.Padding = new Padding(14);
            int row = 0;
            _socksPort = Num(t, row++, "منفذ SOCKS", "");
            _httpPort = Num(t, row++, "منفذ HTTP CONNECT", "");
            _country = Txt(t, row++, "البلد المتوقع للخروج", "");
            _interval = Num(t, row++, "فاصل فحص النفق", "بالثواني");
            _grace = Num(t, row++, "مهلة التحقق قبل القطع", "بالثواني — بعدها يُقطع التطبيق إن لم يثبت مروره عبر النفق");
            _wifiName = Txt(t, row++, "اسم محوّل الواي فاي", "فارغ = اكتشاف تلقائي");
            _proxyUser = Txt(t, row++, "مستخدم البروكسي", "");
            _password = Txt(t, row++, "كلمة سر جديدة", "فارغ = إبقاء الحالية");
            _password.PasswordChar = '●';
            _allowPrivate = Chk(t, row++, "السماح بالوجهات الخاصة/المحلية");
            _cutUnverified = Chk(t, row++, "قطع التطبيق إن لم يثبت مروره عبر النفق");
            _lockEnabled = Chk(t, row++, "قفل جدار الحماية");
            _hookEnabled = Chk(t, row++, "محوّل جسور (الحقن)");
            t.RowCount = row;
            root.Controls.Add(t, 0, 0);

            TableLayoutPanel footer = new TableLayoutPanel();
            footer.Dock = DockStyle.Fill;
            footer.ColumnCount = 1;
            footer.RowCount = 2;
            footer.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            footer.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            footer.Padding = new Padding(14, 4, 14, 12);
            _feedback = new Label();
            _feedback.Text = "";
            UiFit.WrapLabel(_feedback, 600);   // wraps at the cap; row grows
            _feedback.ForeColor = UiColors.ErrFg;
            _feedback.Padding = new Padding(0, 2, 0, 4);
            footer.Controls.Add(_feedback, 0, 0);

            FlowLayoutPanel buttons = new FlowLayoutPanel();
            buttons.FlowDirection = FlowDirection.RightToLeft;
            buttons.WrapContents = false;
            buttons.AutoSize = true;
            buttons.Dock = DockStyle.Fill;
            buttons.Margin = new Padding(0);
            _saveButton = new Button();
            _saveButton.Text = "حفظ وتطبيق";
            _saveButton.AutoSize = true;
            _saveButton.MinimumSize = new Size(120, 36);
            _saveButton.Margin = new Padding(0, 0, 8, 0);
            _saveButton.BackColor = UiColors.Green;
            _saveButton.ForeColor = Color.White;
            _saveButton.FlatStyle = FlatStyle.Flat;
            _saveButton.Font = UiFonts.Get(10f, FontStyle.Bold);
            _saveButton.Click += delegate { OnSave(); };
            UiFit.FitButton(_saveButton);
            buttons.Controls.Add(_saveButton);
            Button cancel = new Button();
            cancel.Text = "إلغاء";
            cancel.AutoSize = true;
            cancel.MinimumSize = new Size(90, 36);
            cancel.Margin = new Padding(0);
            cancel.Font = UiFonts.Get(10f, FontStyle.Bold);
            cancel.Click += delegate { Close(); };
            UiFit.FitButton(cancel);
            buttons.Controls.Add(cancel);
            footer.Controls.Add(buttons, 0, 1);
            root.Controls.Add(footer, 0, 1);
        }

        // A numeric field: Latin digits typed into a plain TextBox
        // (LTR content even inside the RTL form), validated on save.
        private TextBox Num(TableLayoutPanel t, int row, string caption, string hint)
        {
            TextBox tb = Field(t, row, caption, hint);
            tb.RightToLeft = RightToLeft.No;
            return tb;
        }

        private TextBox Txt(TableLayoutPanel t, int row, string caption, string hint)
        {
            return Field(t, row, caption, hint);
        }

        private TextBox Field(TableLayoutPanel t, int row, string caption, string hint)
        {
            t.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            // The label cell is a mini table: the caption (bold-ish,
            // never truncated) and, under it, the hint in a smaller
            // muted line. In 1.0.5 the parenthetical hints were part of
            // the caption in a 245px Dock=Fill column — the captions
            // wrapped mid-parenthesis and clipped («(» dangling,
            // «إبقاء» cut, «الحما» sheared).
            TableLayoutPanel cell = new TableLayoutPanel();
            cell.ColumnCount = 1;
            cell.RowCount = string.IsNullOrEmpty(hint) ? 1 : 2;
            cell.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            if (!string.IsNullOrEmpty(hint)) cell.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            cell.AutoSize = true;
            cell.Dock = DockStyle.Fill;
            cell.Margin = new Padding(0);
            cell.Padding = new Padding(0, 4, 0, 4);
            Label l = new Label();
            l.Text = caption;
            l.TextAlign = ContentAlignment.MiddleLeft;
            UiFit.WrapLabel(l, 290);
            cell.Controls.Add(l, 0, 0);
            if (!string.IsNullOrEmpty(hint))
            {
                Label h = new Label();
                h.Text = hint;
                h.Font = UiFonts.Get(8.5f, FontStyle.Regular);
                h.ForeColor = UiColors.Muted;
                h.TextAlign = ContentAlignment.MiddleLeft;
                UiFit.WrapLabel(h, 290);
                cell.Controls.Add(h, 0, 1);
            }
            t.Controls.Add(cell, 0, row);
            TextBox tb = new TextBox();
            tb.Dock = DockStyle.Fill;
            tb.MinimumSize = new Size(190, 0);
            tb.Margin = new Padding(0, 4, 0, 4);
            t.Controls.Add(tb, 1, row);
            return tb;
        }

        private CheckBox Chk(TableLayoutPanel t, int row, string caption)
        {
            t.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            CheckBox cb = new CheckBox();
            cb.Text = caption;
            cb.AutoSize = true;                 // sizes to its (wrapped) text
            cb.MaximumSize = new Size(600, 0);  // wraps instead of clipping
            cb.Dock = DockStyle.None;
            cb.Anchor = AnchorStyles.Left | AnchorStyles.Right | AnchorStyles.Top;
            cb.Padding = new Padding(0, 7, 0, 7);
            t.Controls.Add(cb, 0, row);
            t.SetColumnSpan(cb, 2);
            return cb;
        }

        private void LoadValues()
        {
            _socksPort.Text = _cfg.SocksPort.ToString(CultureInfo.InvariantCulture);
            _httpPort.Text = _cfg.HttpPort.ToString(CultureInfo.InvariantCulture);
            _country.Text = _cfg.ExpectedCountry;
            _interval.Text = _cfg.TunnelCheckIntervalSec.ToString(CultureInfo.InvariantCulture);
            _grace.Text = _cfg.GuardGraceSec.ToString(CultureInfo.InvariantCulture);
            _wifiName.Text = _cfg.WifiAdapterName;
            _proxyUser.Text = _cfg.ProxyUser;
            _allowPrivate.Checked = _cfg.AllowPrivateTargets;
            _cutUnverified.Checked = _cfg.GuardCutOnUnverified;
            _lockEnabled.Checked = _cfg.LockEnabled;
            _hookEnabled.Checked = _cfg.HookEnabled;
        }

        private void Fail(string caption, string error, Control field)
        {
            _feedback.ForeColor = UiColors.ErrFg;
            _feedback.Text = caption + ": " + error;
            try { field.Focus(); } catch { }
        }

        private void OnSave()
        {
            int socks, http, interval, grace;
            string err;
            if ((err = IntField.Check(_socksPort.Text, 1, 65535, out socks)) != null)
            { Fail("منفذ SOCKS", err, _socksPort); return; }
            if ((err = IntField.Check(_httpPort.Text, 1, 65535, out http)) != null)
            { Fail("منفذ HTTP CONNECT", err, _httpPort); return; }
            if (socks == http)
            { Fail("المنافذ", "يجب أن يختلف منفذ SOCKS عن منفذ HTTP.", _httpPort); return; }
            if ((err = IntField.Check(_interval.Text, 30, 3600, out interval)) != null)
            { Fail("فاصل فحص النفق", err, _interval); return; }
            if ((err = IntField.Check(_grace.Text, 10, 3600, out grace)) != null)
            { Fail("مهلة التحقق قبل القطع", err, _grace); return; }

            _feedback.Text = "";
            _cfg.SocksPort = socks;
            _cfg.HttpPort = http;
            _cfg.ExpectedCountry = _country.Text.Trim();
            _cfg.TunnelCheckIntervalSec = interval;
            _cfg.GuardGraceSec = grace;
            _cfg.WifiAdapterName = _wifiName.Text.Trim();
            _cfg.ProxyUser = _proxyUser.Text.Trim();
            _cfg.AllowPrivateTargets = _allowPrivate.Checked;
            _cfg.GuardCutOnUnverified = _cutUnverified.Checked;
            _cfg.LockEnabled = _lockEnabled.Checked;
            _cfg.HookEnabled = _hookEnabled.Checked;
            try
            {
                if (!string.IsNullOrEmpty(_password.Text))
                    _cfg.SetProxyPassword(_password.Text);
                _cfg.Save();
            }
            catch (Exception ex)
            {
                _feedback.ForeColor = UiColors.ErrFg;
                _feedback.Text = "تعذّر حفظ الإعدادات: " + ex.Message;
                return;
            }
            _manager.Events.Add("config_saved", "ok", "", "من الإعدادات");
            _manager.ApplyConfigChanges();
            // Inline confirmation, then close — no message box.
            _feedback.ForeColor = UiColors.OkFg;
            _feedback.Text = "حُفظت الإعدادات وطُبّقت.";
            _saveButton.Enabled = false;
            if (_closeTimer == null)
            {
                _closeTimer = new System.Windows.Forms.Timer();
                _closeTimer.Interval = 900;
                _closeTimer.Tick += delegate { _closeTimer.Stop(); Close(); };
            }
            _closeTimer.Start();
        }
    }
}
