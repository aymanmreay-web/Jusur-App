// Jusur — shared UI pieces: brand fonts (loaded from assets\fonts next to
// the exe, with a system fallback), brand colors, and the safe-exit dialog.
using System;
using System.Drawing;
using System.Drawing.Text;
using System.IO;
using System.Windows.Forms;

namespace Jusur
{
    public static class UiColors
    {
        public static readonly Color Navy = Color.FromArgb(15, 34, 51);
        public static readonly Color NavyText = Color.FromArgb(188, 205, 220);
        public static readonly Color Green = Color.FromArgb(52, 168, 83);
        public static readonly Color Blue = Color.FromArgb(66, 133, 244);
        public static readonly Color Amber = Color.FromArgb(251, 188, 5);
        public static readonly Color Red = Color.FromArgb(179, 38, 30);
        public static readonly Color OkBg = Color.FromArgb(230, 244, 234);
        public static readonly Color OkFg = Color.FromArgb(20, 108, 46);
        public static readonly Color WarnBg = Color.FromArgb(254, 247, 224);
        public static readonly Color WarnFg = Color.FromArgb(154, 106, 0);
        public static readonly Color ErrBg = Color.FromArgb(252, 232, 230);
        public static readonly Color ErrFg = Color.FromArgb(179, 38, 30);
        public static readonly Color Muted = Color.FromArgb(95, 110, 122);
    }

    public static class UiFonts
    {
        private static PrivateFontCollection _collection;
        private static bool _tried;

        private static void EnsureLoaded()
        {
            if (_tried) return;
            _tried = true;
            try
            {
                string dir = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "assets", "fonts");
                if (!Directory.Exists(dir)) return;
                _collection = new PrivateFontCollection();
                foreach (string f in Directory.GetFiles(dir, "*.ttf"))
                {
                    try { _collection.AddFontFile(f); } catch { }
                }
            }
            catch { _collection = null; }
        }

        public static Font Get(float size, FontStyle style)
        {
            EnsureLoaded();
            if (_collection != null)
            {
                foreach (FontFamily fam in _collection.Families)
                {
                    if (fam.Name.IndexOf("Tajawal", StringComparison.OrdinalIgnoreCase) >= 0
                        || fam.Name.IndexOf("Cairo", StringComparison.OrdinalIgnoreCase) >= 0)
                    {
                        if (fam.IsStyleAvailable(style))
                            return new Font(fam, size, style);
                        return new Font(fam, size);
                    }
                }
            }
            return new Font("Segoe UI", size, style);
        }
    }

    // Layout helpers proven on the owner's real .NET Framework
    // (defect round 2026-12-02): the two recipes every form now uses.
    public static class UiFit
    {
        // Buttons: AutoSize alone under-measures Arabic display fonts
        // (Tajawal/Cairo draw beyond the measured em box) — the header
        // «تصغير» rendered as «تصح». Measure the text with the button's
        // own font and guarantee the minimum size fits it, with air.
        public static void FitButton(Button b)
        {
            try
            {
                Size t = TextRenderer.MeasureText(b.Text, b.Font);
                int w = t.Width + b.Padding.Horizontal + 24;
                int h = t.Height + b.Padding.Vertical + 10;
                if (b.MinimumSize.Width < w || b.MinimumSize.Height < h)
                    b.MinimumSize = new Size(
                        Math.Max(b.MinimumSize.Width, w),
                        Math.Max(b.MinimumSize.Height, h));
            }
            catch { }
        }

        // Wrapping labels inside TableLayoutPanel cells: AutoSize +
        // Anchor Left|Right, NEVER Dock=Fill. A docked AutoSize label
        // is measured at its single-line preferred width and then
        // overflows or wraps at the wrong width on real .NET Framework
        // (the settings labels and the wizard intro both died of this).
        // Anchored to both sides, the label takes the cell's real width
        // and wraps inside it; the AutoSize row grows with the text.
        public static void WrapLabel(Label l, int maxWidth)
        {
            l.AutoSize = true;
            l.Dock = DockStyle.None;
            l.Anchor = AnchorStyles.Left | AnchorStyles.Right | AnchorStyles.Top;
            if (maxWidth > 0) l.MaximumSize = new Size(maxWidth, 0);
        }
    }

    // Safe-exit confirmation: stop apps + engine, with the option to also
    // remove Jusur's firewall rules.
    public sealed class SafeExitForm : Form
    {
        private CheckBox _removeLocks;
        public bool RemoveLocks { get { return _removeLocks.Checked; } }
        public bool Confirmed { get; private set; }

        public SafeExitForm()
        {
            Text = "إيقاف آمن — جسور";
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

            TableLayoutPanel root = new TableLayoutPanel();
            root.Dock = DockStyle.Fill;
            root.AutoSize = true;
            root.Padding = new Padding(16);
            root.ColumnCount = 1;
            root.RowCount = 3;
            root.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            root.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            root.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            Controls.Add(root);

            Label msg = new Label();
            msg.Text = "سيوقف جسور واتساب بيتا وواتساب العادي ثم يوقف المحرك.\nتبقى قواعد القفل في جدار الحماية فعّالة ما لم تطلب إزالتها.";
            UiFit.WrapLabel(msg, 430);   // anchored wrap; the row grows
            root.Controls.Add(msg, 0, 0);

            _removeLocks = new CheckBox();
            _removeLocks.Text = "إزالة قواعد جسور من جدار الحماية أيضاً";
            _removeLocks.AutoSize = true;
            _removeLocks.Dock = DockStyle.None;
            _removeLocks.Anchor = AnchorStyles.Left | AnchorStyles.Right | AnchorStyles.Top;
            _removeLocks.MaximumSize = new Size(430, 0);
            _removeLocks.Padding = new Padding(0, 8, 0, 8);
            root.Controls.Add(_removeLocks, 0, 1);

            FlowLayoutPanel buttons = new FlowLayoutPanel();
            buttons.FlowDirection = FlowDirection.RightToLeft;
            buttons.WrapContents = false;
            buttons.AutoSize = true;
            buttons.Dock = DockStyle.Fill;
            buttons.Margin = new Padding(0);
            Button ok = new Button();
            ok.Text = "إيقاف آمن";
            ok.AutoSize = true;
            ok.MinimumSize = new Size(120, 34);
            ok.Margin = new Padding(0, 0, 8, 0);
            ok.BackColor = UiColors.Red;
            ok.ForeColor = Color.White;
            ok.FlatStyle = FlatStyle.Flat;
            ok.Font = UiFonts.Get(10f, FontStyle.Bold);
            ok.Click += delegate { Confirmed = true; Close(); };
            UiFit.FitButton(ok);
            buttons.Controls.Add(ok);

            Button cancel = new Button();
            cancel.Text = "إلغاء";
            cancel.AutoSize = true;
            cancel.MinimumSize = new Size(100, 34);
            cancel.Margin = new Padding(0);
            cancel.Font = UiFonts.Get(10f, FontStyle.Bold);
            cancel.Click += delegate { Confirmed = false; Close(); };
            UiFit.FitButton(cancel);
            buttons.Controls.Add(cancel);
            root.Controls.Add(buttons, 0, 2);
        }
    }
}
