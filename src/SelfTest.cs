// Jusur — --selftest: console checks that need no Windows-only APIs.
// Config round-trip, hook.cfg writer/parser agreement, firewall complement
// math, DNS packet build/parse + a live loopback DNS exchange, the event
// store, and a full SOCKS5 + HTTP CONNECT handshake against an in-process
// engine instance talking to a loopback echo server. Exit 0 = all pass.
using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text;
using System.Threading;

namespace Jusur
{
    public static class SelfTest
    {
        private static int _pass;
        private static int _fail;

        private sealed class EchoControl { public volatile bool Run = true; }

        private static void Check(string name, bool ok, string detail)
        {
            if (ok) { _pass++; Console.WriteLine("PASS " + name); }
            else { _fail++; Console.WriteLine("FAIL " + name + (string.IsNullOrEmpty(detail) ? "" : " — " + detail)); }
        }

        private static void Check(string name, bool ok) { Check(name, ok, ""); }

        public static int Run()
        {
            Console.WriteLine("== Jusur selftest ==");
            string root = Path.Combine(Path.GetTempPath(), "jusur-selftest-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(root);
            try
            {
                TestJson();
                TestConfig(root);
                TestSettingsNumeric();
                TestDefenderExclusion();
                TestHookCfg();
                TestComplement();
                TestNetworkSelect();
                TestEngineSignature();
                TestPackagesParse();
                TestPackagesRanking(root);
                TestTunnelClassify();
                TestDnsNoServers();
                TestDnsCanned();
                TestDnsLoopback();
                TestEventStore(root);
                TestDpapi();
                TestEngine(root);
                TestHookDllFiles();
                TestUpdater(root);
                TestForest();
                TestBindRetry();
                TestPortsFree();
                TestHookAclPlan();
                TestDetectionEvents(root);
                TestChrome();
                TestSourceScan();
            }
            catch (Exception ex)
            {
                _fail++;
                Console.WriteLine("FAIL selftest crashed — " + ex);
            }
            try { Directory.Delete(root, true); } catch { }
            Console.WriteLine("SELFTEST: " + _pass + " passed, " + _fail + " failed");
            return _fail == 0 ? 0 : 1;
        }

        private static void TestJson()
        {
            Dictionary<string, object> d = Json.ParseObject("{\"a\":1,\"b\":\"x\\ny\",\"c\":[true,null],\"d\":{\"e\":2.5}}");
            Check("json.int", Json.GetInt(d, "a", 0) == 1);
            Check("json.string-escapes", Json.GetString(d, "b", "") == "x\ny");
            List<object> arr = d["c"] as List<object>;
            Check("json.array", arr != null && arr.Count == 2 && (bool)arr[0] && arr[1] == null);
            Dictionary<string, object> inner = d["d"] as Dictionary<string, object>;
            Check("json.nested", inner != null && Math.Abs((double)inner["e"] - 2.5) < 0.001);
            Check("json.escape-roundtrip", Json.ParseObject("{\"s\":" + Json.Q("a\"b\\c\t") + "}").Count == 1);
        }

        private static void TestConfig(string root)
        {
            string dir = Path.Combine(root, "cfg");
            JusurConfig c = JusurConfig.Load(dir);
            c.SocksPort = 11080;
            c.HttpPort = 11081;
            c.ExpectedCountry = "sy";
            c.ChromeProfileDir = "Profile 4";
            c.TunnelCheckIntervalSec = 5;      // clamps to 30
            c.Save();
            JusurConfig back = JusurConfig.Load(dir);
            Check("config.roundtrip", back.SocksPort == 11080 && back.HttpPort == 11081);
            Check("config.chrome-profile-roundtrip", back.ChromeProfileDir == "Profile 4", back.ChromeProfileDir);
            Check("config.country-normalized", back.ExpectedCountry == "SY");
            Check("config.interval-clamped", back.TunnelCheckIntervalSec == 30);

            string dir2 = Path.Combine(root, "cfg-legacy");
            Directory.CreateDirectory(dir2);
            File.WriteAllText(Path.Combine(dir2, "config.json"), "{\"schema\":1,\"socksPort\":9999}");
            JusurConfig legacy = JusurConfig.Load(dir2);
            Check("config.legacy-set-aside", legacy.LoadNote == "legacy-config-set-aside"
                && legacy.SocksPort == 1080 && !File.Exists(Path.Combine(dir2, "config.json")));
        }

        private static void TestSettingsNumeric()
        {
            // The settings dialog's numeric TextBoxes, validated through
            // the same pure helper the dialog uses (IntField.Check).
            int v;
            Check("settings.num-valid", IntField.Check("1080", 1, 65535, out v) == null && v == 1080);
            Check("settings.num-trim", IntField.Check(" 808 ", 1, 65535, out v) == null && v == 808);
            Check("settings.num-leading-zero", IntField.Check("01080", 1, 65535, out v) == null && v == 1080);
            Check("settings.num-empty", IntField.Check("", 1, 65535, out v) != null);
            Check("settings.num-blank", IntField.Check("   ", 1, 65535, out v) != null);
            Check("settings.num-alpha", IntField.Check("10a0", 1, 65535, out v) != null);
            Check("settings.num-negative", IntField.Check("-5", 1, 65535, out v) != null);
            Check("settings.num-arabic-digits", IntField.Check("١٠٨٠", 1, 65535, out v) != null);
            Check("settings.num-below-min", IntField.Check("0", 1, 65535, out v) != null);
            Check("settings.num-at-max", IntField.Check("65535", 1, 65535, out v) == null && v == 65535);
            Check("settings.num-above-max", IntField.Check("65536", 1, 65535, out v) != null);
            Check("settings.num-interval-min", IntField.Check("30", 30, 3600, out v) == null && v == 30);
            Check("settings.num-interval-below", IntField.Check("29", 30, 3600, out v) != null);
            Check("settings.num-grace-min", IntField.Check("10", 10, 3600, out v) == null && v == 10);
            Check("settings.num-grace-max", IntField.Check("3600", 10, 3600, out v) == null && v == 3600);
            Check("settings.num-huge", IntField.Check("99999999999999999999", 1, 65535, out v) != null);
        }

        // Defender self-exclusion: the command construction is pure
        // strings, so the quoting contract (both folders, single-quoted
        // PowerShell literals, apostrophes doubled) is pinned here; the
        // runner itself is Windows-only and exercised on the PC.
        private static void TestDefenderExclusion()
        {
            string add = DefenderExclusion.BuildAddArguments(
                new List<string> { "C:\\Program Files\\Jusur", "C:\\ProgramData\\Jusur" });
            Check("defender.args-flags", add.StartsWith(
                "-NoProfile -WindowStyle Hidden -NonInteractive -Command \"Add-MpPreference -ExclusionPath "), add);
            Check("defender.args-both-paths",
                add.Contains("'C:\\Program Files\\Jusur'") && add.Contains("'C:\\ProgramData\\Jusur'"), add);
            Check("defender.args-quote-escape",
                DefenderExclusion.PsQuote("C:\\O'Brien\\Jusur") == "'C:\\O''Brien\\Jusur'");
            List<string> parsed = DefenderExclusion.ParseExcludedPaths(
                "C:\\Program Files\\Jusur\r\n\r\nC:\\ProgramData\\Jusur\n");
            Check("defender.parse-output", parsed.Count == 2
                && parsed[0] == "C:\\Program Files\\Jusur" && parsed[1] == "C:\\ProgramData\\Jusur");
            List<string> wanted = DefenderExclusion.Targets("C:\\Program Files\\Jusur\\", "C:\\ProgramData\\Jusur");
            Check("defender.targets-normalized", wanted.Count == 2 && wanted[0] == "C:\\Program Files\\Jusur");
            List<string> missing = DefenderExclusion.MissingPaths(wanted,
                new List<string> { "c:\\program files\\jusur\\" });
            Check("defender.missing-diff", missing.Count == 1 && missing[0] == "C:\\ProgramData\\Jusur");
            Check("defender.missing-none", DefenderExclusion.MissingPaths(wanted,
                new List<string> { "C:\\Program Files\\Jusur", "C:\\ProgramData\\Jusur" }).Count == 0);
            Check("defender.query-args",
                DefenderExclusion.BuildQueryArguments().Contains("(Get-MpPreference).ExclusionPath"));
        }

        private static void TestHookCfg()
        {
            JusurConfig c = new JusurConfig();
            c.SocksPort = 1080;
            c.ProxyUser = "jusur";
            c.ProxyPasswordProtected = "QUJDREVGRw==";
            string text = HookManager.BuildHookCfg(c);
            Dictionary<string, string> parsed = HookManager.ParseHookCfg(text);
            string v;
            Check("hookcfg.host", parsed.TryGetValue("proxyHost", out v) && v == "127.0.0.1");
            Check("hookcfg.port", parsed.TryGetValue("proxyPort", out v) && v == "1080");
            Check("hookcfg.user", parsed.TryGetValue("proxyUser", out v) && v == "jusur");
            Check("hookcfg.blob", parsed.TryGetValue("proxyPasswordProtected", out v) && v == "QUJDREVGRw==");
            // The DLL parser is case-insensitive on keys and trims trailing
            // whitespace; the mirror must agree.
            Dictionary<string, string> messy = HookManager.ParseHookCfg("PROXYPORT=2099 \r\nProxyHost=127.0.0.1\r\n");
            Check("hookcfg.dll-parser-mirror", messy.TryGetValue("proxyport", out v) && v == "2099");
        }

        private static void TestComplement()
        {
            string r1 = FirewallLock.BuildRemoteRanges(new List<IPAddress> { IPAddress.Loopback });
            Check("fw.complement.loopback-only",
                r1.Contains("0.0.0.0-127.0.0.0") && r1.Contains("127.0.0.2-255.255.255.255")
                && r1.Contains("::-::") && r1.Contains("::2-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"), r1);
            string r2 = FirewallLock.BuildRemoteRanges(new List<IPAddress> { IPAddress.Loopback, IPAddress.Parse("192.168.137.1") });
            Check("fw.complement.with-hotspot",
                r2.Contains("127.0.0.2-192.168.137.0") && r2.Contains("192.168.137.2-255.255.255.255"), r2);
            string r3 = FirewallLock.BuildRemoteRanges(new List<IPAddress>());
            Check("fw.complement.none-allowed", r3.Contains("0.0.0.0-255.255.255.255"), r3);
        }

        private static AdapterInfo MkAdapter(string name, string desc, NetworkInterfaceType type,
            string[] addrs, string[] gateways, string[] dns)
        {
            AdapterInfo a = new AdapterInfo();
            a.Name = name; a.Description = desc; a.Type = type;
            foreach (string s in addrs) a.Addresses.Add(IPAddress.Parse(s));
            foreach (string s in gateways) a.Gateways.Add(IPAddress.Parse(s));
            foreach (string s in dns) a.DnsServers.Add(IPAddress.Parse(s));
            return a;
        }

        private static void TestNetworkSelect()
        {
            // (a) The owner's live layout: the ICS hosted adapter (wireless
            // type, 192.168.137.1, no gateway, no DNS) enumerated alongside
            // the real Wi-Fi on a phone hotspot. The ICS adapter must be
            // the listen extra, NEVER the uplink.
            AdapterInfo ics = MkAdapter("Local Area Connection* 2",
                "Microsoft Hosted Network Virtual Adapter", NetworkInterfaceType.Wireless80211,
                new string[] { "192.168.137.1" }, new string[0], new string[0]);
            AdapterInfo wifi = MkAdapter("Wi-Fi", "Intel(R) Wireless-AC 9560",
                NetworkInterfaceType.Wireless80211,
                new string[] { "10.101.90.226" }, new string[] { "10.101.90.43" }, new string[] { "10.101.90.43" });
            NetworkState a = NetworkInfo.Select(new List<AdapterInfo> { ics, wifi }, "");
            Check("netselect.ics-not-uplink", a.WifiIp == "10.101.90.226" && a.AdapterName == "Wi-Fi",
                "uplink=" + a.AdapterName + " " + a.WifiIp);
            Check("netselect.dns-from-wifi", a.DnsServers.Count == 1 && a.DnsServers[0].ToString() == "10.101.90.43"
                && !a.DnsFromGateway, "dns=" + a.DnsServers.Count);
            Check("netselect.hotspot-is-listen", a.HotspotIp == "192.168.137.1", "hotspot=" + a.HotspotIp);

            // (b) Wi-Fi with a gateway but no DNS entries → the gateway
            // itself becomes the DNS server (hotspots relay DNS there).
            AdapterInfo wifiNoDns = MkAdapter("Wi-Fi", "Qualcomm Atheros", NetworkInterfaceType.Wireless80211,
                new string[] { "192.168.1.50" }, new string[] { "192.168.1.1" }, new string[0]);
            NetworkState b = NetworkInfo.Select(new List<AdapterInfo> { wifiNoDns }, "");
            Check("netselect.dns-gateway-fallback", b.DnsServers.Count == 1
                && b.DnsServers[0].ToString() == "192.168.1.1" && b.DnsFromGateway,
                "dns=" + b.DnsServers.Count + " fb=" + b.DnsFromGateway);

            // (c) Only the ICS adapter → honest no-uplink, no fake DNS.
            NetworkState c = NetworkInfo.Select(new List<AdapterInfo> { ics }, "");
            Check("netselect.no-uplink", c.WifiIp.Length == 0 && c.DnsServers.Count == 0
                && c.HotspotIp == "192.168.137.1", "wifi=" + c.WifiIp);

            // (d) The user's named adapter wins among wireless candidates.
            AdapterInfo wifi2 = MkAdapter("Wi-Fi 2", "USB WiFi Adapter", NetworkInterfaceType.Wireless80211,
                new string[] { "172.16.0.9" }, new string[] { "172.16.0.1" }, new string[] { "172.16.0.1" });
            NetworkState d = NetworkInfo.Select(new List<AdapterInfo> { wifi, wifi2 }, "Wi-Fi 2");
            Check("netselect.preferred-name", d.AdapterName == "Wi-Fi 2" && d.WifiIp == "172.16.0.9",
                "uplink=" + d.AdapterName);
        }

        private static void TestEngineSignature()
        {
            string s1 = AppManager.BuildEngineSignature(1080, 808, "10.101.90.226", "", "jusur", "pw-one");
            string s2 = AppManager.BuildEngineSignature(1080, 808, "10.101.90.226", "", "jusur", "pw-one");
            Check("engine-sig.stable", s1 == s2);
            Check("engine-sig.port-matters",
                s1 != AppManager.BuildEngineSignature(1081, 808, "10.101.90.226", "", "jusur", "pw-one"));
            Check("engine-sig.password-matters",
                s1 != AppManager.BuildEngineSignature(1080, 808, "10.101.90.226", "", "jusur", "pw-two"));
            Check("engine-sig.listen-matters",
                s1 != AppManager.BuildEngineSignature(1080, 808, "10.101.90.226", "192.168.137.1", "jusur", "pw-one"));
        }

        private static void TestPackagesParse()
        {
            // The owner's real Beta package full name (proven installed).
            const string full = "5319275A.51895FA4EA97F_2.2642.101.0_x64__cv1g1gvanyjgm";
            Check("packages.family", Packages.FamilyNameOf(full) == "5319275A.51895FA4EA97F_cv1g1gvanyjgm",
                Packages.FamilyNameOf(full));
            Check("packages.version", Packages.VersionOf(full) == "2.2642.101.0", Packages.VersionOf(full));
        }

        private static void TestPackagesRanking(string root)
        {
            // Synthetic WindowsApps tree mirroring the owner's machine
            // (the 2026-12-02 wizard failure): the Beta family owns a
            // main x64 package, a neutral SPLIT (resource) package at
            // the SAME version whose folder exists, and a STALE store
            // entry for a newer version whose folder is gone. Ranking
            // must put real packages ahead of the split; verification
            // must skip the stale entry; the verified x64 main package
            // must be the one selected.
            string dir = Path.Combine(root, "windowsapps");
            Directory.CreateDirectory(dir);
            const string fam = "5319275A.51895FA4EA97F";
            string mainName = fam + "_2.2642.101.0_x64__cv1g1gvanyjgm";
            string splitName = fam + "_2.2642.101.0_neutral_split.scale-100_cv1g1gvanyjgm";
            string staleName = fam + "_2.3000.1.0_x64__cv1g1gvanyjgm";
            string mainRoot = Path.Combine(dir, mainName);
            string splitRoot = Path.Combine(dir, splitName);
            Directory.CreateDirectory(mainRoot);
            Directory.CreateDirectory(splitRoot);
            File.WriteAllText(Path.Combine(mainRoot, "AppxManifest.xml"), "<Package/>");
            File.WriteAllText(Path.Combine(splitRoot, "AppxManifest.xml"), "<Package/>");
            // staleName deliberately gets NO folder.

            Check("packages.tier-x64-main", Packages.CandidateTier(mainName) == 0,
                "tier=" + Packages.CandidateTier(mainName));
            Check("packages.tier-neutral-split", Packages.CandidateTier(splitName) == 2,
                "tier=" + Packages.CandidateTier(splitName));

            List<PackageCandidate> cands = new List<PackageCandidate>();
            PackageCandidate cSplit = new PackageCandidate(); cSplit.FullName = splitName; cSplit.Root = splitRoot;
            PackageCandidate cStale = new PackageCandidate(); cStale.FullName = staleName; cStale.Root = Path.Combine(dir, staleName);
            PackageCandidate cMain = new PackageCandidate(); cMain.FullName = mainName; cMain.Root = mainRoot;
            cands.Add(cSplit); cands.Add(cStale); cands.Add(cMain); // deliberately worst-first

            List<PackageCandidate> ranked = Packages.RankCandidates(cands);
            Check("packages.rank-order", ranked.Count == 3
                && ranked[0].FullName == staleName
                && ranked[1].FullName == mainName
                && ranked[2].FullName == splitName,
                ranked.Count == 3 ? ranked[0].FullName + " | " + ranked[1].FullName + " | " + ranked[2].FullName : "count=" + ranked.Count);

            List<WaPackage> verified = Packages.SelectVerified("beta", cands);
            Check("packages.select-verified-x64-wins", verified.Count == 2
                && verified[0].FullName == mainName
                && verified[0].InstallLocation == mainRoot,
                verified.Count > 0 ? verified[0].FullName + " @ " + verified[0].InstallLocation : "none verified");
            Check("packages.select-stale-skipped", verified.Count == 2,
                "count=" + verified.Count);
        }

        private static void TestTunnelClassify()
        {
            // The owner's live capture (2026-12-02 01:20): ipinfo's free
            // quota exhausted on a shared exit IP. A 429 must classify as
            // rate-limited + reachable — never as a wrong exit.
            const string body429 = "{\"status\": 429, \"error\": {\"title\": \"Rate limit hit\", \"message\": \"Sign up at ipinfo.io\"}}";
            TunnelResult rl = TunnelChecker.Classify(429, body429, "SY");
            Check("tunnel.429-ratelimited", rl.RateLimited && rl.Reachable && !rl.Ok,
                "rl=" + rl.RateLimited + " reach=" + rl.Reachable + " ok=" + rl.Ok);
            Check("tunnel.429-not-wrong-country", rl.Error == TunnelChecker.RateLimitError, rl.Error);
            // The body's own status field classifies the same way even if
            // the status line were lost.
            TunnelResult rlBody = TunnelChecker.Classify(200, body429, "SY");
            Check("tunnel.body429-ratelimited", rlBody.RateLimited && rlBody.Reachable && !rlBody.Ok);
            TunnelResult ok = TunnelChecker.Classify(200, "{\"ip\":\"1.2.3.4\",\"country\":\"SY\"}", "SY");
            Check("tunnel.200-sy-ok", ok.Ok && ok.Reachable && !ok.RateLimited && ok.Ip == "1.2.3.4" && ok.Country == "SY");
            TunnelResult bad = TunnelChecker.Classify(200, "{\"ip\":\"5.6.7.8\",\"country\":\"NL\"}", "SY");
            Check("tunnel.200-foreign-wrong-country", !bad.Ok && bad.Reachable && !bad.RateLimited && bad.Country == "NL"
                && bad.Error.IndexOf("NL") >= 0, bad.Error);
            TunnelResult e500 = TunnelChecker.Classify(500, "{\"error\":\"boom\"}", "SY");
            Check("tunnel.500-reachable-not-ok", !e500.Ok && e500.Reachable && !e500.RateLimited
                && e500.Error.IndexOf("500") >= 0, e500.Error);
            TunnelResult none = TunnelChecker.Classify(0, "", "SY");
            Check("tunnel.no-response-unreachable", !none.Ok && !none.Reachable && !none.RateLimited);
            // Error surfacing: the flattened text must carry the INNER
            // messages — a bare "A call to SSPI failed, see inner
            // exception" is exactly what hid the cause on 2026-12-02.
            Exception chain = new Exception("outer wrap",
                new IOException("middle wrap",
                    new InvalidOperationException("inner-most cause")));
            string flat = TunnelChecker.DescribeError(chain);
            Check("tunnel.error-flatten-includes-inner",
                flat.IndexOf("outer wrap") >= 0 && flat.IndexOf("middle wrap") >= 0
                && flat.IndexOf("inner-most cause") >= 0, flat);
        }

        private static void TestDnsNoServers()
        {
            // Zero servers must fail loudly with the exact string that now
            // lands in proxy.jsonl — never a silent 1 ms death.
            DnsResolver r = new DnsResolver();
            r.Servers = new List<IPAddress>();
            DnsResult res = r.Resolve("ipinfo.io");
            Check("dns.no-servers-error", !res.Ok && res.Error == "no DNS servers known",
                "err=" + res.Error);
        }

        private static byte[] BuildCannedResponse(ushort id, byte flagsLo, string host, byte[] answerIp)
        {
            using (MemoryStream ms = new MemoryStream())
            {
                ms.WriteByte((byte)(id >> 8)); ms.WriteByte((byte)id);
                ms.WriteByte(0x81); ms.WriteByte(flagsLo);
                ms.WriteByte(0); ms.WriteByte(1);   // QD
                ms.WriteByte(0); ms.WriteByte((byte)(answerIp != null ? 1 : 0));   // AN
                ms.WriteByte(0); ms.WriteByte(0);
                ms.WriteByte(0); ms.WriteByte(0);
                foreach (string label in host.Split(new char[] { '.' }))
                {
                    byte[] lb = Encoding.ASCII.GetBytes(label);
                    ms.WriteByte((byte)lb.Length);
                    ms.Write(lb, 0, lb.Length);
                }
                ms.WriteByte(0);
                ms.WriteByte(0); ms.WriteByte(1);
                ms.WriteByte(0); ms.WriteByte(1);
                if (answerIp != null)
                {
                    ms.WriteByte(0xC0); ms.WriteByte(0x0C);         // name pointer
                    ms.WriteByte(0); ms.WriteByte(1);               // A
                    ms.WriteByte(0); ms.WriteByte(1);               // IN
                    ms.WriteByte(0); ms.WriteByte(0); ms.WriteByte(0); ms.WriteByte(60); // TTL
                    ms.WriteByte(0); ms.WriteByte(4);
                    ms.Write(answerIp, 0, 4);
                }
                return ms.ToArray();
            }
        }

        private static void TestDnsCanned()
        {
            DnsResult res = new DnsResult();
            byte[] resp = BuildCannedResponse(0x1234, 0x80, "example.com", new byte[] { 1, 2, 3, 4 });
            DnsResolver.ParseResponse(resp, 0x1234, res);
            Check("dns.canned-a", res.Ok && res.Addresses.Count == 1 && res.Addresses[0].ToString() == "1.2.3.4",
                "rcode=" + res.Rcode + " err=" + res.Error);
            DnsResult nx = new DnsResult();
            byte[] respNx = BuildCannedResponse(0x1234, 0x83, "nope.example", null);
            DnsResolver.ParseResponse(respNx, 0x1234, nx);
            Check("dns.canned-nxdomain", nx.Rcode == 3 && !nx.Ok);
            DnsResult wrongId = new DnsResult();
            DnsResolver.ParseResponse(resp, 0x9999, wrongId);
            Check("dns.id-mismatch-rejected", wrongId.Addresses.Count == 0 && wrongId.Error.Length > 0);
        }

        private sealed class DnsServerState
        {
            public volatile bool GotQuery;
            public volatile bool SentReply;
            public string Error = "";
        }

        private static void TestDnsLoopback()
        {
            const int port = 15399;
            DnsServerState state = new DnsServerState();
            Socket server = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
            server.Bind(new IPEndPoint(IPAddress.Loopback, port));
            Thread t = new Thread(delegate ()
            {
                try
                {
                    byte[] buf = new byte[2048];
                    EndPoint from = new IPEndPoint(IPAddress.Any, 0);
                    int n = server.ReceiveFrom(buf, ref from);
                    state.GotQuery = true;
                    byte[] query = new byte[n];
                    Buffer.BlockCopy(buf, 0, query, 0, n);
                    byte[] resp;
                    using (MemoryStream ms = new MemoryStream())
                    {
                        ms.WriteByte(query[0]); ms.WriteByte(query[1]);
                        ms.WriteByte(0x81); ms.WriteByte(0x80);
                        ms.WriteByte(0); ms.WriteByte(1);
                        ms.WriteByte(0); ms.WriteByte(1);
                        ms.WriteByte(0); ms.WriteByte(0);
                        ms.WriteByte(0); ms.WriteByte(0);
                        ms.Write(query, 12, query.Length - 12);
                        ms.WriteByte(0xC0); ms.WriteByte(0x0C);
                        ms.WriteByte(0); ms.WriteByte(1);
                        ms.WriteByte(0); ms.WriteByte(1);
                        ms.WriteByte(0); ms.WriteByte(0); ms.WriteByte(0); ms.WriteByte(60);
                        ms.WriteByte(0); ms.WriteByte(4);
                        ms.Write(new byte[] { 1, 2, 3, 4 }, 0, 4);
                        resp = ms.ToArray();
                    }
                    // Reply from a socket bound to the same port and connected
                    // to the asker (some sandboxes drop any other UDP shape).
                    using (Socket reply = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp))
                    {
                        reply.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, true);
                        reply.Bind(new IPEndPoint(IPAddress.Loopback, port));
                        reply.Connect(from);
                        reply.Send(resp);
                    }
                    state.SentReply = true;
                }
                catch (Exception ex) { state.Error = ex.Message; }
            }) { IsBackground = true };
            t.Start();
            try
            {
                DnsResolver r = new DnsResolver();
                r.BindAddress = IPAddress.Loopback;
                r.Servers = new List<IPAddress> { IPAddress.Loopback };
                r.ServerPort = port;
                r.TimeoutMs = 3000;
                DnsResult res = r.Resolve("jusur.test");
                if (res.Ok && res.Addresses.Count == 1 && res.Addresses[0].ToString() == "1.2.3.4")
                {
                    Check("dns.loopback-live", true);
                }
                else if (!state.GotQuery || !state.SentReply)
                {
                    // The environment itself blocked the loopback UDP
                    // exchange (seen in restricted sandboxes); the resolver
                    // cannot be blamed. On an unrestricted host (the build
                    // PC) this same check runs for real and must pass.
                    Console.WriteLine("SKIP dns.loopback-live (environment blocked the exchange: "
                        + (state.Error.Length > 0 ? state.Error : res.Error) + ")");
                }
                else
                {
                    Check("dns.loopback-live", false, "rcode=" + res.Rcode + " err=" + res.Error);
                }
            }
            finally
            {
                try { server.Close(); } catch { }
            }
        }

        private static void TestEventStore(string root)
        {
            string dir = Path.Combine(root, "events");
            Directory.CreateDirectory(dir);
            EventStore es = new EventStore(dir);
            es.Add("leak_detected", "error", "beta", "157.240.210.60:443");
            es.Add("wa_cut_leak", "error", "beta", "");
            es.Add("wa_started", "ok", "beta", "root=1");
            es.Add("wa_stopped", "info", "beta", "");
            es.Add("network_changed", "info", "", "");
            List<JusurEvent> today = es.AllToday();
            TodaySummary s = es.GetTodaySummary();
            Check("events.today-count", today.Count == 5, "count=" + today.Count);
            Check("events.summary", s.Leaks == 1 && s.Cuts == 1 && s.Launches == 1 && s.NetworkChanges == 1,
                "leaks=" + s.Leaks + " cuts=" + s.Cuts + " launches=" + s.Launches + " net=" + s.NetworkChanges);
            Check("events.arabic-render", today.Count > 0 && es.Recent(1)[0].Message.Length > 0);
        }

        private static void TestDpapi()
        {
            if (!Dpapi.IsSupported)
            {
                Console.WriteLine("SKIP dpapi (non-Windows host)");
                return;
            }
            string enc = Dpapi.ProtectBase64("s3cret-كلمة");
            string dec = Dpapi.UnprotectBase64(enc);
            Check("dpapi.roundtrip", dec == "s3cret-كلمة");
        }

        private static void TestEngine(string root)
        {
            // Echo server on loopback.
            TcpListener echo = new TcpListener(IPAddress.Loopback, 0);
            echo.Start();
            int echoPort = ((IPEndPoint)echo.LocalEndpoint).Port;
            EchoControl echoCtl = new EchoControl();
            Thread echoThread = new Thread(delegate ()
            {
                while (echoCtl.Run)
                {
                    try
                    {
                        Socket c = echo.AcceptSocket();
                        Thread h = new Thread(delegate ()
                        {
                            try
                            {
                                byte[] buf = new byte[4096];
                                int n;
                                while ((n = c.Receive(buf)) > 0) c.Send(buf, 0, n, SocketFlags.None);
                            }
                            catch { }
                            try { c.Close(); } catch { }
                        }) { IsBackground = true };
                        h.Start();
                    }
                    catch { break; }
                }
            }) { IsBackground = true };
            echoThread.Start();

            string dir = Path.Combine(root, "engine");
            Directory.CreateDirectory(dir);
            try
            {
                JusurConfig cfg = new JusurConfig();
                cfg.SocksPort = 18080;
                cfg.HttpPort = 18081;
                cfg.AllowPrivateTargets = true;
                using (ProxyEngine engine = new ProxyEngine(cfg, dir))
                {
                    engine.OutgoingIp = IPAddress.Loopback;
                    Check("engine.starts", engine.Start(), engine.LastError);
                    Check("engine.socks-echo", SocksEcho(18080, echoPort, "jusur-socks"));
                    Check("engine.http-echo", HttpEcho(18081, echoPort, "jusur-http"));
                    engine.Stop();
                }
                JusurConfig cfg2 = new JusurConfig();
                cfg2.SocksPort = 18082;
                cfg2.HttpPort = 18083;
                cfg2.AllowPrivateTargets = false;
                using (ProxyEngine engine2 = new ProxyEngine(cfg2, dir))
                {
                    engine2.OutgoingIp = IPAddress.Loopback;
                    Check("engine.blocked-starts", engine2.Start(), engine2.LastError);
                    int code = SocksConnectCode(18082, echoPort);
                    Check("engine.private-target-blocked", code == 2, "reply code=" + code);
                    engine2.Stop();
                }
            }
            finally
            {
                echoCtl.Run = false;
                try { echo.Stop(); } catch { }
            }
        }

        private static Socket ConnectLoopback(int port)
        {
            Socket s = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
            s.SendTimeout = 5000;
            s.Connect(new IPEndPoint(IPAddress.Loopback, port));
            return s;
        }

        private static byte[] ReadExact(Socket s, int count)
        {
            byte[] buf = new byte[count];
            int off = 0;
            while (off < count)
            {
                int n = ProxyEngine.ReceiveWait(s, buf, off, count - off, 5000);
                if (n <= 0) return null;
                off += n;
            }
            return buf;
        }

        private static bool SocksEcho(int proxyPort, int echoPort, string payload)
        {
            try
            {
                using (Socket s = ConnectLoopback(proxyPort))
                {
                    s.Send(new byte[] { 5, 1, 0 });
                    byte[] g = ReadExact(s, 2);
                    if (g == null || g[0] != 5 || g[1] != 0) return false;
                    byte[] ip = IPAddress.Loopback.GetAddressBytes();
                    byte[] req = new byte[] { 5, 1, 0, 1, ip[0], ip[1], ip[2], ip[3], (byte)(echoPort >> 8), (byte)echoPort };
                    s.Send(req);
                    byte[] head = ReadExact(s, 4);
                    if (head == null || head[1] != 0) return false;
                    ReadExact(s, 6);
                    byte[] data = Encoding.UTF8.GetBytes(payload);
                    s.Send(data);
                    byte[] back = ReadExact(s, data.Length);
                    return back != null && Encoding.UTF8.GetString(back) == payload;
                }
            }
            catch { return false; }
        }

        private static int SocksConnectCode(int proxyPort, int echoPort)
        {
            try
            {
                using (Socket s = ConnectLoopback(proxyPort))
                {
                    s.Send(new byte[] { 5, 1, 0 });
                    byte[] g = ReadExact(s, 2);
                    if (g == null || g[1] != 0) return -1;
                    byte[] ip = IPAddress.Loopback.GetAddressBytes();
                    byte[] req = new byte[] { 5, 1, 0, 1, ip[0], ip[1], ip[2], ip[3], (byte)(echoPort >> 8), (byte)echoPort };
                    s.Send(req);
                    byte[] head = ReadExact(s, 4);
                    return head == null ? -1 : head[1];
                }
            }
            catch { return -1; }
        }

        private static bool HttpEcho(int proxyPort, int echoPort, string payload)
        {
            try
            {
                using (Socket s = ConnectLoopback(proxyPort))
                {
                    string req = "CONNECT 127.0.0.1:" + echoPort + " HTTP/1.1\r\nHost: 127.0.0.1:" + echoPort + "\r\n\r\n";
                    s.Send(Encoding.ASCII.GetBytes(req));
                    StringBuilder sb = new StringBuilder();
                    byte[] buf = new byte[1024];
                    while (sb.ToString().IndexOf("\r\n\r\n") < 0)
                    {
                        int n = ProxyEngine.ReceiveWait(s, buf, 0, buf.Length, 5000);
                        if (n <= 0) return false;
                        sb.Append(Encoding.ASCII.GetString(buf, 0, n));
                    }
                    if (sb.ToString().IndexOf("200") < 0) return false;
                    byte[] data = Encoding.UTF8.GetBytes(payload);
                    s.Send(data);
                    byte[] back = ReadExact(s, data.Length);
                    return back != null && Encoding.UTF8.GetString(back) == payload;
                }
            }
            catch { return false; }
        }

        private static void TestUpdater(string root)
        {
            // Version compare: newer / equal / older, segment counts,
            // and garbage tolerance.
            Check("update.ver-newer", Updater.IsNewer("1.0.2", "1.0.1"));
            Check("update.ver-equal", !Updater.IsNewer("1.0.1", "1.0.1"));
            Check("update.ver-older", !Updater.IsNewer("1.0.0", "1.0.1"));
            Check("update.ver-segments", Updater.IsNewer("1.1", "1.0.9") && Updater.IsNewer("2.0", "1.9.9"));
            Check("update.ver-garbage", Updater.CompareVersions("x", "") == 0 && Updater.IsNewer("1.0.1", ""));

            // Manifest parse: a well-formed manifest, and rejection of
            // broken/incomplete ones.
            string good = "{\"version\":\"1.0.2\",\"notes\":\"n\","
                + "\"files\":[{\"name\":\"Jusur.exe\",\"sha256\":\"AB12\",\"url\":\"https://x/y.b64\",\"encoding\":\"base64\"},"
                + "{\"name\":\"hook/JusurHook64.dll\",\"sha256\":\"CD34\",\"url\":\"https://x/z.b64\",\"encoding\":\"base64\"}]}";
            UpdateManifest m = Updater.ParseManifest(good);
            Check("update.manifest-parse", m != null && m.Version == "1.0.2" && m.Files.Count == 2
                && m.Files[1].Name == "hook/JusurHook64.dll" && m.Files[0].Encoding == "base64");
            Check("update.manifest-bad-json", Updater.ParseManifest("{not json") == null);
            Check("update.manifest-no-files", Updater.ParseManifest("{\"version\":\"1.0.2\",\"files\":[]}") == null);
            Check("update.manifest-no-version", Updater.ParseManifest("{\"files\":[{\"name\":\"a\",\"sha256\":\"b\",\"url\":\"c\"}]}") == null);
            UpdateManifest rt = Updater.ParseManifest(Updater.ManifestToJson(m));
            Check("update.manifest-roundtrip", rt != null && rt.Version == m.Version && rt.Files.Count == 2
                && rt.Files[0].Sha256 == "AB12");

            // Hash verify on real temp files: accept the right hash,
            // reject a wrong one and a missing file.
            string dir = Path.Combine(root, "upd");
            Directory.CreateDirectory(dir);
            string f = Path.Combine(dir, "bin.dat");
            byte[] data = new byte[] { 0, 1, 2, 250, 251, 65, 66, 67 };
            File.WriteAllBytes(f, data);
            string hash = Updater.Sha256Hex(data);
            Check("update.hash-file-matches", Updater.Sha256File(f) == hash);
            Check("update.hash-accept", Updater.VerifyFile(f, hash));
            Check("update.hash-accept-case", Updater.VerifyFile(f, hash.ToUpperInvariant()));
            Check("update.hash-reject", !Updater.VerifyFile(f, Updater.Sha256Hex(new byte[] { 9 })));
            Check("update.hash-missing", !Updater.VerifyFile(Path.Combine(dir, "nope.dat"), hash));

            // Payload decode: base64 round-trip verifies; a tampered
            // payload and a wrong expected hash are rejected.
            string b64 = Convert.ToBase64String(data);
            byte[] payload = System.Text.Encoding.ASCII.GetBytes(b64);
            byte[] decoded = Updater.DecodePayload(payload, "base64", hash);
            Check("update.decode-base64", decoded != null && decoded.Length == data.Length && decoded[3] == 250);
            Check("update.decode-raw", Updater.DecodePayload(data, "", hash) != null);
            Check("update.decode-tampered", Updater.DecodePayload(
                System.Text.Encoding.ASCII.GetBytes(Convert.ToBase64String(new byte[] { 1, 2, 3 })), "base64", hash) == null);
            Check("update.decode-wrong-hash", Updater.DecodePayload(payload, "base64",
                Updater.Sha256Hex(new byte[] { 7 })) == null);
        }

        private static void TestForest()
        {
            // The WebView2-tie matcher: a real EBWebView command line
            // carries the package family name inside --user-data-dir.
            const string fam = "5319275A.51895FA4EA97F_cv1g1gvanyjgm";
            string wv = "\"C:\\Program Files (x86)\\Microsoft\\EdgeWebView\\Application\\msedgewebview2.exe\" "
                + "--embedded-browser-webview=1 --webview-exe-name=WhatsApp.Root.exe "
                + "--user-data-dir=\"C:\\Users\\x\\AppData\\Local\\Packages\\" + fam + "\\LocalState\\EBWebView\"";
            Check("forest.cmdline-tie", ProcessTree.CommandLineMentions(wv, fam));
            Check("forest.cmdline-other-app", !ProcessTree.CommandLineMentions(wv, "5319275A.WhatsAppDesktop_cv1g1gvanyjgm"));
            Check("forest.cmdline-null", !ProcessTree.CommandLineMentions(null, fam) && !ProcessTree.CommandLineMentions(wv, ""));

            // 1.0.8 forensics: leak/hook-failure events carry image,
            // parent and a truncated command line.
            List<ProcInfo> dsnap = new List<ProcInfo>();
            dsnap.Add(new ProcInfo { Pid = 10, ParentPid = 1, ExeName = "WhatsApp.Root.exe" });
            dsnap.Add(new ProcInfo { Pid = 20, ParentPid = 10, ExeName = "msedgewebview2.exe" });
            string d1 = ProcessTree.Describe(20, dsnap, delegate (int pid) { return wv; });
            Check("describe.fields", d1.Contains("image=msedgewebview2.exe") && d1.Contains("parent=10 (WhatsApp.Root.exe)")
                && d1.Contains("--webview-exe-name=WhatsApp.Root.exe"), d1);
            string d2 = ProcessTree.Describe(99, dsnap, delegate (int pid) { return null; });
            Check("describe.unknown-pid", d2.Contains("image=?") && d2.Contains("(unreadable)"), d2);
            string d3 = ProcessTree.Describe(20, dsnap, delegate (int pid) { return new string('x', 900); });
            Check("describe.truncates", d3.Length < 500 && d3.EndsWith("..."), d3.Length.ToString());

            // Forest composition with synthetic providers: root tree +
            // install-folder process + command-line-tied WebView2 whose
            // parent is NOT in the tree (the reparented-orphan case);
            // an unrelated WebView2 must stay out.
            WaPackage pkg = new WaPackage();
            pkg.FamilyName = fam;
            pkg.InstallLocation = "C:\\Program Files\\WindowsApps\\PKG";
            List<ProcInfo> snap = new List<ProcInfo>();
            snap.Add(new ProcInfo { Pid = 100, ParentPid = 4, ExeName = "WhatsApp.Root.exe" });
            snap.Add(new ProcInfo { Pid = 101, ParentPid = 100, ExeName = "WhatsApp.exe" });
            snap.Add(new ProcInfo { Pid = 102, ParentPid = 999, ExeName = "msedgewebview2.exe" });  // orphan, tied by cmdline
            snap.Add(new ProcInfo { Pid = 103, ParentPid = 999, ExeName = "msedgewebview2.exe" });  // other app's WebView2
            snap.Add(new ProcInfo { Pid = 104, ParentPid = 999, ExeName = "helper.exe" });          // runs from the pkg folder
            Dictionary<int, string> paths = new Dictionary<int, string>();
            paths[104] = "C:\\Program Files\\WindowsApps\\PKG\\helper.exe";
            Dictionary<int, string> cmds = new Dictionary<int, string>();
            cmds[102] = wv;
            cmds[103] = "--user-data-dir=\"C:\\Users\\x\\AppData\\Local\\Packages\\Other.App\\EBWebView\"";
            HashSet<int> forest = ProcessTree.ForestOf(pkg, snap, 100,
                delegate (ProcInfo p) { string s; return paths.TryGetValue(p.Pid, out s) ? s : null; },
                delegate (int pid) { string s; return cmds.TryGetValue(pid, out s) ? s : null; });
            Check("forest.set", forest.Contains(100) && forest.Contains(101) && forest.Contains(102) && forest.Contains(104)
                && !forest.Contains(103) && forest.Count == 4,
                "count=" + forest.Count);
        }

        private static void TestBindRetry()
        {
            // (i) A held port released mid-wait → the retry succeeds.
            TcpListener holder = new TcpListener(IPAddress.Loopback, 0);
            holder.Start();
            int port = ((IPEndPoint)holder.LocalEndpoint).Port;
            Thread releaser = new Thread(delegate ()
            {
                Thread.Sleep(1200);
                try { holder.Stop(); } catch { }
            }) { IsBackground = true };
            releaser.Start();
            bool okReleased = ProxyEngine.RunBindWithRetry(delegate (out bool retryable)
            {
                TcpListener l = new TcpListener(IPAddress.Loopback, port);
                try { l.Start(); l.Stop(); retryable = false; return true; }
                catch (SocketException ex) { retryable = ex.SocketErrorCode == SocketError.AddressAlreadyInUse; return false; }
            }, 6000, 200);
            Check("bindretry.released-mid-wait", okReleased);

            // (ii) Never released → false after the timeout.
            TcpListener holder2 = new TcpListener(IPAddress.Loopback, 0);
            holder2.Start();
            int port2 = ((IPEndPoint)holder2.LocalEndpoint).Port;
            System.Diagnostics.Stopwatch sw = System.Diagnostics.Stopwatch.StartNew();
            bool okNever = ProxyEngine.RunBindWithRetry(delegate (out bool retryable)
            {
                TcpListener l = new TcpListener(IPAddress.Loopback, port2);
                try { l.Start(); l.Stop(); retryable = false; return true; }
                catch (SocketException ex) { retryable = ex.SocketErrorCode == SocketError.AddressAlreadyInUse; return false; }
            }, 700, 150);
            sw.Stop();
            try { holder2.Stop(); } catch { }
            Check("bindretry.never-released", !okNever && sw.ElapsedMilliseconds >= 600,
                "ok=" + okNever + " elapsed=" + sw.ElapsedMilliseconds);

            // (iii) A non-retryable failure stops at once.
            int attempts = 0;
            bool okFatal = ProxyEngine.RunBindWithRetry(delegate (out bool retryable)
            {
                attempts++;
                retryable = false;
                return false;
            }, 5000, 100);
            Check("bindretry.non-retryable-immediate", !okFatal && attempts == 1, "attempts=" + attempts);
        }

        private static void TestPortsFree()
        {
            TcpListener holder = new TcpListener(IPAddress.Loopback, 0);
            holder.Start();
            int port = ((IPEndPoint)holder.LocalEndpoint).Port;
            Check("portsfree.held-is-false", !Updater.WaitForPortsFree(new int[] { port }, 600));
            try { holder.Stop(); } catch { }
            Check("portsfree.released-is-true", Updater.WaitForPortsFree(new int[] { port }, 3000));
            Check("portsfree.empty-is-true", Updater.WaitForPortsFree(new int[0], 100));
        }

        private static void TestHookAclPlan()
        {
            // The AppContainer grant plan: the SID string must be the
            // ALL APPLICATION PACKAGES SID and must parse where the
            // host supports SID parsing (mono may not — then SKIP).
            Check("hookacl.sid-value", HookManager.AllApplicationPackagesSid == "S-1-15-2-1",
                HookManager.AllApplicationPackagesSid);
            // 1.0.7: WebView2 renderer/GPU/utility children run in a
            // RESTRICTED AppContainer (a LowBox token with a
            // restricted-SID list). Windows' access check for such a
            // token requires the DACL to satisfy the normal group list
            // AND the restricted-SID list separately, and the
            // restricted list carries S-1-15-2-2 in place of
            // S-1-15-2-1 — granting only the first SID (1.0.6) passed
            // the first check and failed the second, so the DLL read
            // was denied and LoadLibraryW returned NULL inside exactly
            // those child processes while the non-restricted browser
            // root injected fine. Both SIDs must now be distinct and
            // both must be granted (ApplyHookAcls checked below).
            Check("hookacl.restricted-sid-value",
                HookManager.AllRestrictedApplicationPackagesSid == "S-1-15-2-2",
                HookManager.AllRestrictedApplicationPackagesSid);
            Check("hookacl.sids-distinct",
                HookManager.AllApplicationPackagesSid != HookManager.AllRestrictedApplicationPackagesSid);
            try
            {
                System.Security.Principal.SecurityIdentifier sid =
                    new System.Security.Principal.SecurityIdentifier(HookManager.AllApplicationPackagesSid);
                Check("hookacl.sid-parses", sid.Value == "S-1-15-2-1", sid.Value);
                System.Security.Principal.SecurityIdentifier restrictedSid =
                    new System.Security.Principal.SecurityIdentifier(HookManager.AllRestrictedApplicationPackagesSid);
                Check("hookacl.restricted-sid-parses", restrictedSid.Value == "S-1-15-2-2", restrictedSid.Value);
            }
            catch { Console.WriteLine("SKIP hookacl.sid-parses (host cannot parse SIDs)"); }
        }

        private static void TestDetectionEvents(string root)
        {
            // Detection events must RENDER through their templates (a
            // missing template falls back to the raw type string).
            string dir = Path.Combine(root, "detection");
            Directory.CreateDirectory(dir);
            EventStore es = new EventStore(dir);
            es.Add("wa_detected", "ok", "normal", "C:\\Program Files\\WindowsApps\\X — الإصدار 2.0");
            es.Add("wa_not_detected", "warn", "beta", "لم يُعثر على الحزمة");
            es.Add("wa_hook_injected", "ok", "beta", "pid 42");
            List<JusurEvent> recent = es.Recent(10);
            bool found = false, missing = false, injected = false;
            foreach (JusurEvent e in recent)
            {
                if (e.Type == "wa_detected" && e.Message.IndexOf("مثبّتاً") >= 0) found = true;
                if (e.Type == "wa_not_detected" && e.Message.IndexOf("غير مثبّت") >= 0) missing = true;
                if (e.Type == "wa_hook_injected" && e.Message.IndexOf("حُقن") >= 0) injected = true;
            }
            Check("detection.templates-render", found && missing && injected,
                "found=" + found + " missing=" + missing + " injected=" + injected);
        }

        private static void TestChrome()
        {
            // Local State parsing: the real profile.info_cache shape,
            // including a "Profile 4" directory.
            string json = "{\"profile\":{\"info_cache\":{"
                + "\"Default\":{\"name\":\"الشخص 1\",\"avatar_icon\":\"x\"},"
                + "\"Profile 1\":{\"name\":\"العمل\"},"
                + "\"Profile 4\":{\"name\":\"Profile 4\"}"
                + "}},\"browser\":{\"enabled_labs_experiments\":[]}}";
            List<ChromeProfile> profiles = ChromeLauncher.ParseLocalState(json);
            Check("chrome.parse-count", profiles.Count == 3, "count=" + profiles.Count);
            bool has4 = false, hasDefault = false;
            foreach (ChromeProfile p in profiles)
            {
                if (p.Dir == "Profile 4") has4 = true;
                if (p.Dir == "Default" && p.Name == "الشخص 1") hasDefault = true;
            }
            Check("chrome.parse-profile4", has4);
            Check("chrome.parse-default-name", hasDefault);
            Check("chrome.parse-malformed", ChromeLauncher.ParseLocalState("{not json").Count == 0
                && ChromeLauncher.ParseLocalState("").Count == 0
                && ChromeLauncher.ParseLocalState("{\"profile\":{}}").Count == 0);
            Check("chrome.build-args", ChromeLauncher.BuildArguments("Profile 4") == "--profile-directory=\"Profile 4\"",
                ChromeLauncher.BuildArguments("Profile 4"));
            Check("chrome.cmdline-quoted", ChromeLauncher.ProfileDirOfCommandLine(
                "\"C:\\chrome.exe\" --profile-directory=\"Profile 4\" --no-first-run") == "Profile 4");
            Check("chrome.cmdline-bare", ChromeLauncher.ProfileDirOfCommandLine(
                "chrome.exe --profile-directory=Default") == "Default");
            Check("chrome.cmdline-default", ChromeLauncher.ProfileDirOfCommandLine(
                "\"C:\\chrome.exe\" --type=renderer") == "Default");
        }

        private static void TestSourceScan()
        {
            // Guard for the mono-vs-Framework API trap behind 1.0.4's
            // crash (MissingMethodException: String.Split(char, …) —
            // present in mono's mscorlib, absent from .NET Framework
            // 4.8, so it compiled and passed here yet killed every
            // launch on the owner's PC). The net48 reference-assembly
            // compile gate is the primary defence; this scan is the
            // tripwire that travels with the selftest. Patterns are
            // built by concatenation so this file — which names them —
            // does not match itself.
            string q = "'";
            string[] patterns = new string[]
            {
                ".Split(" + q, ".Contains(" + q, ".StartsWith(" + q, ".EndsWith(" + q,
                "Array" + ".Empty", "String" + ".Create", "Convert" + ".ToHexString",
                "Enum" + ".Parse<", "Path" + ".GetRelativePath", "HashCode" + "."
            };
            string baseDir = AppDomain.CurrentDomain.BaseDirectory;
            string srcDir = null;
            foreach (string cand in new string[]
            {
                Path.Combine(baseDir, "src"),
                Path.Combine(baseDir, "..", "src"),
                Path.Combine(baseDir, "..", "..", "src")
            })
            {
                if (File.Exists(Path.Combine(cand, "Packages.cs"))) { srcDir = cand; break; }
            }
            if (srcDir == null)
            {
                Console.WriteLine("SKIP source.fx48-scan (src tree not beside the exe)");
                return;
            }
            List<string> hits = new List<string>();
            foreach (string file in Directory.GetFiles(srcDir, "*.cs"))
            {
                string text = File.ReadAllText(file);
                foreach (string p in patterns)
                {
                    if (text.IndexOf(p, StringComparison.Ordinal) >= 0)
                        hits.Add(Path.GetFileName(file) + " -> " + p);
                }
            }
            Check("source.fx48-scan", hits.Count == 0, string.Join("; ", hits.ToArray()));
        }

        private static void TestHookDllFiles()
        {
            string dir = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "hook");
            string dll64 = Path.Combine(dir, "JusurHook64.dll");
            if (!File.Exists(dll64))
            {
                Console.WriteLine("SKIP hook-dll (not built next to the exe)");
                return;
            }
            string err;
            Check("hookdll.pe-and-export", HookManager.VerifyDll(dll64, out err), err);
            CheckHookDllImports("hookdll", dll64);
            string dll32 = Path.Combine(dir, "JusurHook32.dll");
            if (File.Exists(dll32)) CheckHookDllImports("hookdll32", dll32);
        }

        // The 1.0.9 import diet, enforced: a hook DLL may import ONLY
        // real system DLLs. Any api-ms-win-* entry is an API-set CRT
        // forwarder — the dependency class the freestanding relink
        // removed because a lowbox (AppContainer) loader can refuse a
        // DLL that resolves through API sets it does not map (the
        // LoadLibraryW-NULL failures in the owner's 1.0.7 report).
        private static void CheckHookDllImports(string prefix, string path)
        {
            List<string> imports = HookManager.ImportedDllNames(path);
            List<string> apiset = new List<string>();
            List<string> foreign = new List<string>();
            foreach (string raw in imports)
            {
                string n = raw.ToLowerInvariant();
                if (n.StartsWith("api-ms-win-", StringComparison.Ordinal)) apiset.Add(raw);
                else if (n != "kernel32.dll" && n != "ws2_32.dll" && n != "crypt32.dll" && n != "msvcrt.dll")
                    foreign.Add(raw);
            }
            Check(prefix + ".imports-no-apiset", imports.Count > 0 && apiset.Count == 0,
                apiset.Count > 0 ? string.Join(", ", apiset.ToArray()) : (imports.Count == 0 ? "no imports parsed" : ""));
            Check(prefix + ".imports-system-only", imports.Count > 0 && foreign.Count == 0,
                string.Join(", ", foreign.ToArray()));
        }
    }
}
