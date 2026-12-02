// Jusur — event store: JSONL file + Arabic rendering + today's summary.
using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Text;

namespace Jusur
{
    public sealed class JusurEvent
    {
        public DateTime TsUtc;
        public string Type = "";
        public string Level = "info";   // info | ok | warn | error
        public string App = "";         // beta | normal | ""
        public string Message = "";     // rendered Arabic text
        public string Detail = "";

        public string ToJson()
        {
            StringBuilder sb = new StringBuilder();
            sb.Append("{\"ts\":").Append(Json.Q(TsUtc.ToString("o", CultureInfo.InvariantCulture)));
            sb.Append(",\"type\":").Append(Json.Q(Type));
            sb.Append(",\"level\":").Append(Json.Q(Level));
            sb.Append(",\"app\":").Append(Json.Q(App));
            sb.Append(",\"msg\":").Append(Json.Q(Message));
            sb.Append(",\"detail\":").Append(Json.Q(Detail));
            sb.Append("}");
            return sb.ToString();
        }

        public static JusurEvent FromJson(string line)
        {
            Dictionary<string, object> d = Json.ParseObject(line);
            JusurEvent e = new JusurEvent();
            DateTime ts;
            if (DateTime.TryParse(Json.GetString(d, "ts", ""), CultureInfo.InvariantCulture,
                    DateTimeStyles.RoundtripKind, out ts))
                e.TsUtc = ts.ToUniversalTime();
            e.Type = Json.GetString(d, "type", "");
            e.Level = Json.GetString(d, "level", "info");
            e.App = Json.GetString(d, "app", "");
            e.Message = Json.GetString(d, "msg", "");
            e.Detail = Json.GetString(d, "detail", "");
            return e;
        }
    }

    public sealed class TodaySummary
    {
        public int Leaks;
        public int Cuts;
        public int NetworkChanges;
        public int Launches;
        public long LongestRunSec;
    }

    public sealed class EventStore
    {
        private readonly RotatingLog _log;
        private readonly object _lock = new object();
        private readonly List<JusurEvent> _recent = new List<JusurEvent>();
        private const int RecentKeep = 400;

        public EventStore(string dataDir)
        {
            _log = new RotatingLog(Path.Combine(dataDir, "events.jsonl"), 5L * 1024 * 1024, 3);
            LoadRecent();
        }

        public string EventsPath { get { return _log.Path; } }

        public static string AppNameAr(string app)
        {
            if (app == "beta") return "واتساب بيتا";
            if (app == "normal") return "واتساب العادي";
            return "جسور";
        }

        // Arabic message templates. {app} is replaced with the Arabic app name.
        private static string Template(string type)
        {
            switch (type)
            {
                case "app_started": return "بدأ جسور العمل";
                case "app_safe_exit": return "إيقاف آمن: أُوقف كل شيء بأمر المستخدم";
                case "engine_started": return "محرك جسور يعمل ويستمع";
                case "engine_stopped": return "توقف محرك جسور";
                case "engine_failed": return "فشل تشغيل محرك جسور";
                case "tunnel_ok": return "فحص النفق ناجح — الخروج من البلد المتوقع";
                case "tunnel_failed": return "فحص النفق: الخروج لا يطابق البلد المتوقع";
                case "tunnel_check_failed": return "تعذر إتمام فحص النفق";
                case "wa_started": return "شُغّل {app} عبر جسور";
                case "wa_stopped": return "أُوقف {app}";
                case "wa_tunnel_connected": return "{app} اتصل عبر النفق فعلياً";
                case "wa_cut_leak": return "قُطع {app} للأمان: اتصال مباشر خارج النفق";
                case "leak_detected": return "تسرّب: {app} اتصل مباشرة خارج النفق";
                case "wa_cut_unverified": return "قُطع {app} للأمان: لم يثبت مروره عبر النفق";
                case "wa_open_outside": return "{app} مفتوح خارج جسور (نافذة حقيقية)";
                case "wa_hook_failed": return "فشل حقن محوّل جسور في {app}";
                case "wa_hook_injected": return "حُقن محوّل جسور في عملية من {app}";
                case "wa_detected": return "عُثر على {app} مثبّتاً";
                case "wa_not_detected": return "{app} غير مثبّت على هذا الجهاز";
                case "hook_acl_failed": return "تعذّر ضبط صلاحيات مجلد المحوّل لحزم التطبيقات";
                case "chrome_started": return "شُغّل متصفح كروم المحمي عبر جسور";
                case "chrome_stopped": return "أُوقف متصفح كروم المحمي";
                case "chrome_launch_failed": return "فشل تشغيل متصفح كروم المحمي";
                case "chrome_outside": return "بروفايل كروم يعمل خارج جسور";
                case "wa_launch_failed": return "فشل تشغيل {app}";
                case "lock_applied": return "طُبق قفل جدار الحماية على {app}";
                case "lock_failed": return "فشل قفل جدار الحماية لـ{app}";
                case "lock_removed": return "أُزيل قفل جدار الحماية عن {app}";
                case "network_changed": return "تغيّر عنوان الواي فاي — أُعيد الربط والقفل والتحقق";
                case "network_lost": return "فُقد عنوان الواي فاي";
                case "network_selected": return "اختير الاتصال الصاعد وخوادم DNS";
                case "dns_no_servers": return "لا خوادم DNS معروفة على الاتصال الصاعد — حلّ الأسماء متوقف";
                case "hook_deployed": return "نُشر محوّل جسور الداخلي";
                case "hook_deploy_failed": return "فشل نشر محوّل جسور الداخلي";
                case "guard_engine_dead": return "توقف المحرك أثناء عمل التطبيقات — قُطعت للأمان";
                case "config_saved": return "حُفظت الإعدادات";
                case "config_note": return "ملاحظة على ملف الإعدادات";
                case "wizard_completed": return "اكتمل معالج الإعداد الأول";
                case "acl_failed": return "تعذر ضبط صلاحيات مجلد البيانات";
                case "startup_took_over": return "نسخة سابقة عالقة أُغلقت وبُدئ بجسور من جديد";
                case "defender_exclusion": return "استثناء جسور في Windows Defender";
                case "proxy_auth_failed": return "فشلت مصادقة بروكسي من عميل محلي";
                default: return type;
            }
        }

        public JusurEvent Add(string type, string level, string app, string detail)
        {
            JusurEvent e = new JusurEvent();
            e.TsUtc = DateTime.UtcNow;
            e.Type = type;
            e.Level = level ?? "info";
            e.App = app ?? "";
            e.Detail = detail ?? "";
            e.Message = Template(type).Replace("{app}", AppNameAr(app));
            _log.AppendLine(e.ToJson());
            lock (_lock)
            {
                _recent.Add(e);
                while (_recent.Count > RecentKeep) _recent.RemoveAt(0);
            }
            return e;
        }

        private void LoadRecent()
        {
            try
            {
                if (!File.Exists(_log.Path)) return;
                string[] lines = File.ReadAllLines(_log.Path);
                int start = Math.Max(0, lines.Length - RecentKeep);
                for (int i = start; i < lines.Length; i++)
                {
                    if (string.IsNullOrWhiteSpace(lines[i])) continue;
                    try { _recent.Add(JusurEvent.FromJson(lines[i])); } catch { }
                }
            }
            catch { }
        }

        public List<JusurEvent> Recent(int max)
        {
            lock (_lock)
            {
                List<JusurEvent> copy = new List<JusurEvent>(_recent);
                copy.Reverse();
                if (copy.Count > max) copy.RemoveRange(max, copy.Count - max);
                return copy;
            }
        }

        public List<JusurEvent> AllToday()
        {
            List<JusurEvent> result = new List<JusurEvent>();
            DateTime todayLocal = DateTime.Now.Date;
            try
            {
                if (File.Exists(_log.Path))
                {
                    foreach (string line in File.ReadLines(_log.Path))
                    {
                        if (string.IsNullOrWhiteSpace(line)) continue;
                        try
                        {
                            JusurEvent e = JusurEvent.FromJson(line);
                            if (e.TsUtc.ToLocalTime().Date == todayLocal) result.Add(e);
                        }
                        catch { }
                    }
                }
            }
            catch { }
            return result;
        }

        public TodaySummary GetTodaySummary()
        {
            TodaySummary s = new TodaySummary();
            List<JusurEvent> evs = AllToday();
            Dictionary<string, DateTime> runStart = new Dictionary<string, DateTime>();
            foreach (JusurEvent e in evs)
            {
                switch (e.Type)
                {
                    case "leak_detected": s.Leaks++; break;
                    case "wa_cut_leak":
                    case "wa_cut_unverified":
                    case "guard_engine_dead": s.Cuts++; break;
                    case "network_changed": s.NetworkChanges++; break;
                    case "wa_started":
                        s.Launches++;
                        runStart[e.App] = e.TsUtc;
                        break;
                }
                if (e.Type == "wa_stopped" || e.Type == "wa_cut_leak" || e.Type == "wa_cut_unverified")
                {
                    DateTime st;
                    if (runStart.TryGetValue(e.App, out st))
                    {
                        long secs = (long)(e.TsUtc - st).TotalSeconds;
                        if (secs > s.LongestRunSec) s.LongestRunSec = secs;
                        runStart.Remove(e.App);
                    }
                }
            }
            foreach (KeyValuePair<string, DateTime> kv in runStart)
            {
                long secs = (long)(DateTime.UtcNow - kv.Value).TotalSeconds;
                if (secs > s.LongestRunSec) s.LongestRunSec = secs;
            }
            return s;
        }
    }
}
