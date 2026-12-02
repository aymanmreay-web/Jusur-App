// Jusur — --screenshot <folder>: an off-screen layout harness.
//
// The sandbox that builds Jusur renders WinForms through mono, which
// is NOT the shipping runtime — its TableLayoutPanel measurement
// differs from .NET Framework, so a "looks fine" verdict from the
// sandbox has repeatedly been wrong on the owner's real Windows.
// This mode is the corrective: it constructs the dashboard, the
// wizard and the settings dialog against a stub AppManager (built,
// never started — no engine, no threads, no network) and renders
// each with Control.DrawToBitmap at the process DPI. Run it on the
// machine whose pixels matter (the owner's PC), send the PNGs back,
// and layout verdicts come from real .NET Framework rendering.
using System;
using System.Drawing;
using System.Drawing.Imaging;
using System.IO;
using System.Windows.Forms;

namespace Jusur
{
    public static class ScreenshotHarness
    {
        public static int Run(string folder)
        {
            string tmp = Path.Combine(Path.GetTempPath(), "jusur-shots-" + Guid.NewGuid().ToString("N"));
            try
            {
                Directory.CreateDirectory(folder);
                Directory.CreateDirectory(tmp);

                JusurConfig cfg = JusurConfig.Load(tmp);
                cfg.FirstRunCompleted = true;   // no wizard pop-up over the dashboard shot
                EventStore events = new EventStore(tmp);
                events.Add("app_started", "info", "", "");
                events.Add("network_selected", "info", "", "uplink=Wi-Fi 192.168.1.50; gateway=192.168.1.1; dns=192.168.1.1; listen=127.0.0.1,192.168.137.1");
                events.Add("engine_started", "ok", "", "SOCKS 1080 / HTTP 808");
                events.Add("tunnel_ok", "ok", "", "46.58.242.164 — SY — 635ms");
                events.Add("wa_started", "ok", "beta", "");

                string appDir = AppDomain.CurrentDomain.BaseDirectory;
                AppManager manager = new AppManager(cfg, events, appDir);   // never Started: stub state
                TrayContext tray = new TrayContext(manager, cfg, events);
                MainForm main = tray.DashboardForm;
                Render(main, Path.Combine(folder, "mainform.png"));

                // Second shot at the form's minimum size: the header
                // buttons must wrap to a second row — never clip, never
                // ride over the brand.
                main.Size = main.MinimumSize;
                main.PerformLayout();
                Render(main, Path.Combine(folder, "mainform-min.png"));

                using (WizardForm wizard = new WizardForm(cfg, manager))
                    Render(wizard, Path.Combine(folder, "wizard.png"));

                using (SettingsForm settings = new SettingsForm(cfg, manager))
                    Render(settings, Path.Combine(folder, "settings.png"));

                using (SafeExitForm safeExit = new SafeExitForm())
                    Render(safeExit, Path.Combine(folder, "safeexit.png"));

                UpdateManifest um = new UpdateManifest();
                um.Version = "9.9.9";
                um.Notes = "ملاحظات إصدار تجريبية لعرض نافذة التحديث في مصيدة اللقطات.";
                using (UpdateForm update = new UpdateForm(um, cfg, manager, delegate (string s) { }))
                    Render(update, Path.Combine(folder, "update.png"));

                Console.WriteLine("SCREENSHOTS: written to " + folder);
                return 0;
            }
            catch (Exception ex)
            {
                Console.WriteLine("SCREENSHOT FAILED: " + ex);
                return 1;
            }
            finally
            {
                try { Directory.Delete(tmp, true); } catch { }
            }
        }

        private static void Render(Form form, string path)
        {
            form.StartPosition = FormStartPosition.Manual;
            form.Location = new Point(-32000, -32000);
            if (!form.Visible) form.Show();
            form.PerformLayout();
            using (Bitmap bmp = new Bitmap(form.Width, form.Height))
            {
                form.DrawToBitmap(bmp, new Rectangle(0, 0, form.Width, form.Height));
                bmp.Save(path, ImageFormat.Png);
            }
            Console.WriteLine("  " + Path.GetFileName(path) + " (" + form.Width + "x" + form.Height + ")");
        }
    }
}
