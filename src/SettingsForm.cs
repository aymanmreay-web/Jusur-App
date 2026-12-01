// Jusur — settings dialog. Saving validates, writes the config atomically,
// and applies changes (engine restart, hook redeploy, lock rebuild).
using System;
using System.Drawing;
using System.Windows.Forms;

namespace Jusur
{
    public sealed class SettingsForm : Form
    {
        private readonly JusurConfig _cfg;
        private readonly AppManager _manager;

        private NumericUpDown _socksPort, _httpPort, _interval, _grace;
        private TextBox _country, _wifiName, _proxyUser, _password;
        private CheckBox _allowPrivate, _cutUnverified, _lockEnabled, _hookEnabled;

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
            ClientSize = new Size(520, 560);
            Font = UiFonts.Get(10f, FontStyle.Regular);
            BuildLayout();
            LoadValues();
        }

        private void BuildLayout()
        {
            TableLayoutPanel t = new TableLayoutPanel();
            t.Dock = DockStyle.Fill;
            t.ColumnCount = 2;
            t.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 42));
            t.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 58));
            t.Padding = new Padding(12);
            int row = 0;
            _socksPort = Num(t, row++, "منفذ SOCKS", 1, 65535);
            _httpPort = Num(t, row++, "منفذ HTTP CONNECT", 1, 65535);
            _country = Txt(t, row++, "البلد المتوقع للخروج");
            _interval = Num(t, row++, "فاصل فحص النفق (ثانية)", 30, 3600);
            _grace = Num(t, row++, "مهلة التحقق قبل القطع (ثانية)", 10, 3600);
            _wifiName = Txt(t, row++, "اسم محوّل الواي فاي (فارغ = تلقائي)");
            _proxyUser = Txt(t, row++, "مستخدم البروكسي");
            _password = Txt(t, row++, "كلمة سر جديدة (فارغ = إبقاء)");
            _password.PasswordChar = '●';
            _allowPrivate = Chk(t, row++, "السماح بالوجهات الخاصة/المحلية");
            _cutUnverified = Chk(t, row++, "قطع التطبيق إن لم يثبت مروره عبر النفق");
            _lockEnabled = Chk(t, row++, "قفل جدار الحماية");
            _hookEnabled = Chk(t, row++, "محوّل جسور (الحقن)");
            t.RowCount = row + 1;

            FlowLayoutPanel buttons = new FlowLayoutPanel();
            buttons.FlowDirection = FlowDirection.RightToLeft;
            buttons.Dock = DockStyle.Fill;
            Button save = new Button();
            save.Text = "حفظ وتطبيق";
            save.AutoSize = true;
            save.Height = 36;
            save.BackColor = UiColors.Green;
            save.ForeColor = Color.White;
            save.FlatStyle = FlatStyle.Flat;
            save.Click += delegate { OnSave(); };
            buttons.Controls.Add(save);
            Button cancel = new Button();
            cancel.Text = "إلغاء";
            cancel.AutoSize = true;
            cancel.Height = 36;
            cancel.Click += delegate { Close(); };
            buttons.Controls.Add(cancel);
            t.Controls.Add(buttons, 0, row);
            t.SetColumnSpan(buttons, 2);
            Controls.Add(t);
        }

        private NumericUpDown Num(TableLayoutPanel t, int row, string caption, int min, int max)
        {
            t.RowStyles.Add(new RowStyle(SizeType.Absolute, 38));
            Label l = new Label();
            l.Text = caption;
            l.TextAlign = ContentAlignment.MiddleLeft;
            l.Dock = DockStyle.Fill;
            t.Controls.Add(l, 0, row);
            NumericUpDown n = new NumericUpDown();
            n.Minimum = min;
            n.Maximum = max;
            n.Dock = DockStyle.Fill;
            t.Controls.Add(n, 1, row);
            return n;
        }

        private TextBox Txt(TableLayoutPanel t, int row, string caption)
        {
            t.RowStyles.Add(new RowStyle(SizeType.Absolute, 38));
            Label l = new Label();
            l.Text = caption;
            l.TextAlign = ContentAlignment.MiddleLeft;
            l.Dock = DockStyle.Fill;
            t.Controls.Add(l, 0, row);
            TextBox tb = new TextBox();
            tb.Dock = DockStyle.Fill;
            t.Controls.Add(tb, 1, row);
            return tb;
        }

        private CheckBox Chk(TableLayoutPanel t, int row, string caption)
        {
            t.RowStyles.Add(new RowStyle(SizeType.Absolute, 34));
            CheckBox cb = new CheckBox();
            cb.Text = caption;
            cb.Dock = DockStyle.Fill;
            t.Controls.Add(cb, 0, row);
            t.SetColumnSpan(cb, 2);
            return cb;
        }

        private void LoadValues()
        {
            _socksPort.Value = _cfg.SocksPort;
            _httpPort.Value = _cfg.HttpPort;
            _country.Text = _cfg.ExpectedCountry;
            _interval.Value = _cfg.TunnelCheckIntervalSec;
            _grace.Value = _cfg.GuardGraceSec;
            _wifiName.Text = _cfg.WifiAdapterName;
            _proxyUser.Text = _cfg.ProxyUser;
            _allowPrivate.Checked = _cfg.AllowPrivateTargets;
            _cutUnverified.Checked = _cfg.GuardCutOnUnverified;
            _lockEnabled.Checked = _cfg.LockEnabled;
            _hookEnabled.Checked = _cfg.HookEnabled;
        }

        private void OnSave()
        {
            if ((int)_socksPort.Value == (int)_httpPort.Value)
            {
                MessageBox.Show("يجب أن يختلف منفذ SOCKS عن منفذ HTTP.", "جسور", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }
            _cfg.SocksPort = (int)_socksPort.Value;
            _cfg.HttpPort = (int)_httpPort.Value;
            _cfg.ExpectedCountry = _country.Text.Trim();
            _cfg.TunnelCheckIntervalSec = (int)_interval.Value;
            _cfg.GuardGraceSec = (int)_grace.Value;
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
                MessageBox.Show("تعذّر حفظ الإعدادات: " + ex.Message, "جسور", MessageBoxButtons.OK, MessageBoxIcon.Error);
                return;
            }
            _manager.Events.Add("config_saved", "ok", "", "من الإعدادات");
            _manager.ApplyConfigChanges();
            MessageBox.Show("حُفظت الإعدادات وطُبّقت.", "جسور", MessageBoxButtons.OK, MessageBoxIcon.Information);
            Close();
        }
    }
}
