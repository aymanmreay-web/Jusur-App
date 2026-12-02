// Jusur — tunnel verification: fetch https://ipinfo.io/json THROUGH the
// built-in proxy (SOCKS5 → TLS), so the check exercises the real data path.
// The result is honest: a green exit exists only when ipinfo answers from
// the expected country over that path.
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Text;

namespace Jusur
{
    public sealed class TunnelResult
    {
        public bool Ok;
        // True when ANY HTTP response arrived through the proxy — the path
        // carried traffic end-to-end, whatever the verdict on the exit.
        public bool Reachable;
        // True when ipinfo refused with a rate limit (HTTP 429, or a body
        // whose status field is 429). A rate limit is NOT a tunnel failure:
        // the exit-country confirmation is simply deferred.
        public bool RateLimited;
        public string Ip = "";
        public string Country = "";
        public string Error = "";
        public long LatencyMs;
        public DateTime AtUtc = DateTime.MinValue;
    }

    public sealed class TunnelChecker
    {
        // Shown wherever a rate-limited check surfaces: honest and calm —
        // the tunnel works, only the exit confirmation is postponed.
        public const string RateLimitError =
            "خدمة التحقق مشغولة الآن (تجاوز حدّ المعدّل) — النفق يعمل، والخروج يُعاد التحقق منه لاحقاً";

        // The full exception chain, outermost first. A bare outer
        // message like "A call to SSPI failed, see inner exception"
        // hides the actual cause (the owner's 2026-12-02 wizard
        // failure) — every tunnel error that reaches the UI or the
        // event log goes through this, so the real reason is on record.
        public static string DescribeError(Exception ex)
        {
            if (ex == null) return "";
            List<string> parts = new List<string>();
            for (Exception cur = ex; cur != null; cur = cur.InnerException)
            {
                string m = cur.Message ?? "";
                if (m.Length > 0 && !parts.Contains(m)) parts.Add(m);
                if (parts.Count >= 5) break;
            }
            return string.Join(" ← ", parts.ToArray());
        }

        private readonly JusurConfig _cfg;

        // The check asks the proxy to resolve ipinfo.io (SOCKS domain form),
        // so no local resolver is needed here; the parameter is accepted for
        // symmetry with the engine wiring and future direct-path checks.
        public TunnelChecker(JusurConfig cfg, DnsResolver dns)
        {
            _cfg = cfg;
        }

        public TunnelResult CheckNow()
        {
            TunnelResult r;
            Stopwatch sw = Stopwatch.StartNew();
            try
            {
                int httpStatus;
                byte[] payload = FetchViaProxy("ipinfo.io", 443, "/json", out httpStatus);
                string text = Encoding.UTF8.GetString(payload);
                r = Classify(httpStatus, text, _cfg.ExpectedCountry);
            }
            catch (Exception ex)
            {
                r = new TunnelResult();
                r.Ok = false;
                r.Error = DescribeError(ex);
            }
            sw.Stop();
            r.LatencyMs = sw.ElapsedMilliseconds;
            r.AtUtc = DateTime.UtcNow;
            return r;
        }

        // Pure response classification, kept static and side-effect free so
        // the selftest can pin every branch. httpStatus is the status line
        // of the response that came back THROUGH the proxy (0 = none).
        public static TunnelResult Classify(int httpStatus, string body, string expectedCountry)
        {
            TunnelResult r = new TunnelResult();
            r.Reachable = httpStatus > 0;
            Dictionary<string, object> d = null;
            try { d = Json.ParseObject(body ?? ""); } catch { d = null; }
            int bodyStatus = 0;
            if (d != null)
            {
                r.Ip = Json.GetString(d, "ip", "");
                r.Country = Json.GetString(d, "country", "");
                bodyStatus = Json.GetInt(d, "status", 0);
            }
            if (httpStatus == 429 || bodyStatus == 429)
            {
                // ipinfo's free quota is shared per exit IP and DOES run
                // out in the field. The response itself proves the path
                // works; only the country confirmation is deferred. Never
                // report this as a wrong exit.
                r.RateLimited = true;
                r.Ok = false;
                r.Error = RateLimitError;
                return r;
            }
            if (httpStatus == 200)
            {
                r.Ok = string.Equals(r.Country, expectedCountry, StringComparison.OrdinalIgnoreCase)
                       && r.Ip.Length > 0;
                if (!r.Ok)
                    r.Error = "الخروج من " + (r.Country.Length > 0 ? r.Country : "؟") + " بدل " + expectedCountry;
                return r;
            }
            if (httpStatus > 0)
            {
                r.Ok = false;
                r.Error = "خدمة التحقق ردّت بـ HTTP " + httpStatus + " — تعذّر تأكيد الخروج الآن";
                return r;
            }
            r.Ok = false;
            r.Error = "لا ردّ من خدمة التحقق";
            return r;
        }

        // The device-wide exit (system route — normally the VPN), for the
        // comparison panel. Direct HTTPS, short timeout.
        public TunnelResult DirectExit()
        {
            TunnelResult r = new TunnelResult();
            try
            {
                HttpWebRequest req = (HttpWebRequest)WebRequest.Create("https://ipinfo.io/json");
                req.Timeout = 8000;
                req.ReadWriteTimeout = 8000;
                req.UserAgent = "Jusur";
                using (HttpWebResponse resp = (HttpWebResponse)req.GetResponse())
                using (StreamReader sr = new StreamReader(resp.GetResponseStream(), Encoding.UTF8))
                {
                    string text = sr.ReadToEnd();
                    Dictionary<string, object> d = Json.ParseObject(text);
                    r.Ip = Json.GetString(d, "ip", "");
                    r.Country = Json.GetString(d, "country", "");
                    r.Ok = r.Ip.Length > 0;
                }
            }
            catch (Exception ex)
            {
                r.Ok = false;
                r.Error = DescribeError(ex);
            }
            r.AtUtc = DateTime.UtcNow;
            return r;
        }

        // Marks a failure inside the TLS handshake itself, so the
        // caller can retry the fetch with a reduced protocol set on a
        // FRESH connection (a half-failed SslStream is unusable).
        private sealed class TlsHandshakeFailure : Exception
        {
            public TlsHandshakeFailure(Exception inner)
                : base("TLS handshake failed", inner) { }
        }

        private byte[] FetchViaProxy(string host, int port, string path, out int httpStatus)
        {
            try
            {
                return FetchViaProxyTls(host, port, path,
                    SslProtocols.Tls12 | SslProtocols.Tls13, out httpStatus);
            }
            catch (TlsHandshakeFailure)
            {
                // TLS 1.3 in the protocol set makes SslStream throw on
                // runtimes whose Schannel has no TLS 1.3 (e.g. .NET
                // Framework on Windows 10). Retry the whole fetch with
                // TLS 1.2 alone — ipinfo sits behind Cloudflare, which
                // requires TLS >= 1.2, and the legacy Framework default
                // protocol set gets the handshake killed there (the
                // owner's "A call to SSPI failed" wizard failure; the
                // old PRO app passed because it never relied on that
                // default).
                return FetchViaProxyTls(host, port, path,
                    SslProtocols.Tls12, out httpStatus);
            }
        }

        private byte[] FetchViaProxyTls(string host, int port, string path, SslProtocols protocols, out int httpStatus)
        {
            httpStatus = 0;
            using (Socket s = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp))
            {
                s.ReceiveTimeout = 15000;
                s.SendTimeout = 15000;
                s.Connect(new IPEndPoint(IPAddress.Loopback, _cfg.SocksPort));
                SocksHandshake(s, host, port);
                using (NetworkStream ns = new NetworkStream(s, false))
                using (SslStream ssl = new SslStream(ns, false, ValidateCert))
                {
                    try
                    {
                        // Explicit protocols, never the runtime default:
                        // the default set negotiates too low for
                        // Cloudflare-fronted endpoints and the handshake
                        // dies inside SSPI.
                        ssl.AuthenticateAsClient(host, null, protocols, false);
                    }
                    catch (Exception ex)
                    {
                        throw new TlsHandshakeFailure(ex);
                    }
                    byte[] req = Encoding.ASCII.GetBytes(
                        "GET " + path + " HTTP/1.1\r\nHost: " + host + "\r\nUser-Agent: Jusur\r\nConnection: close\r\n\r\n");
                    ssl.Write(req, 0, req.Length);
                    ssl.Flush();
                    using (MemoryStream ms = new MemoryStream())
                    {
                        byte[] buf = new byte[8192];
                        int n;
                        while ((n = ssl.Read(buf, 0, buf.Length)) > 0) ms.Write(buf, 0, n);
                        byte[] all = ms.ToArray();
                        string head = Encoding.ASCII.GetString(all, 0, Math.Min(all.Length, 4096));
                        int idx = head.IndexOf("\r\n\r\n");
                        if (idx < 0) throw new IOException("Malformed HTTP response from ipinfo");
                        // Status line: "HTTP/1.1 200 OK" — surface the code
                        // so a 429 is classified as a rate limit, not as a
                        // broken tunnel.
                        int lineEnd = head.IndexOf("\r\n");
                        string statusLine = lineEnd > 0 ? head.Substring(0, lineEnd) : head;
                        string[] parts = statusLine.Split(new char[] { ' ' });
                        int code;
                        if (parts.Length >= 2 && int.TryParse(parts[1], out code)) httpStatus = code;
                        int bodyStart = idx + 4;
                        // Handle chunked encoding minimally: ipinfo answers
                        // with a small JSON body; if a chunk size line is
                        // present, strip chunk framing.
                        string bodyText = Encoding.UTF8.GetString(all, bodyStart, all.Length - bodyStart);
                        if (head.IndexOf("Transfer-Encoding: chunked", StringComparison.OrdinalIgnoreCase) >= 0)
                            bodyText = Dechunk(bodyText);
                        return Encoding.UTF8.GetBytes(bodyText);
                    }
                }
            }
        }

        private static string Dechunk(string text)
        {
            StringBuilder sb = new StringBuilder();
            int i = 0;
            while (i < text.Length)
            {
                int eol = text.IndexOf("\r\n", i);
                if (eol < 0) break;
                int size;
                if (!int.TryParse(text.Substring(i, eol - i).Trim(), System.Globalization.NumberStyles.HexNumber, null, out size)) break;
                if (size == 0) break;
                int start = eol + 2;
                if (start + size > text.Length) size = text.Length - start;
                sb.Append(text.Substring(start, size));
                i = start + size + 2;
            }
            return sb.ToString();
        }

        private static bool ValidateCert(object sender, System.Security.Cryptography.X509Certificates.X509Certificate cert,
            System.Security.Cryptography.X509Certificates.X509Chain chain, SslPolicyErrors errors)
        {
            return errors == SslPolicyErrors.None;
        }

        // Wizard self-test: connect to our own proxy, authenticate, and ask
        // for a CONNECT to a closed loopback port. Reaching the CONNECT reply
        // (any code) proves the engine accepted our credentials; an auth
        // rejection is reported distinctly. Returns "" on success.
        public static string TestProxyAuth(JusurConfig cfg)
        {
            try
            {
                using (Socket s = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp))
                {
                    s.ReceiveTimeout = 8000;
                    s.SendTimeout = 8000;
                    s.Connect(new IPEndPoint(IPAddress.Loopback, cfg.SocksPort));
                    TunnelChecker helper = new TunnelChecker(cfg, null);
                    try
                    {
                        helper.SocksHandshake(s, "127.0.0.1", 9);
                    }
                    catch (IOException ex)
                    {
                        // A CONNECT refusal (code 5) surfaces as an exception
                        // in the handshake helper; auth errors say so.
                        if (ex.Message.IndexOf("authentication", StringComparison.OrdinalIgnoreCase) >= 0
                            || ex.Message.IndexOf("auth", StringComparison.OrdinalIgnoreCase) >= 0
                            || ex.Message.IndexOf("refused the check", StringComparison.OrdinalIgnoreCase) >= 0)
                            return ex.Message;
                        return "";
                    }
                    return "";
                }
            }
            catch (Exception ex)
            {
                return ex.Message;
            }
        }

        private void SocksHandshake(Socket s, string host, int port)
        {
            string password = _cfg.HasProxyPassword ? _cfg.GetProxyPassword() : "";
            if (string.IsNullOrEmpty(password))
            {
                SendAll(s, new byte[] { 5, 1, 0 });
                byte[] resp = ReadExact(s, 2);
                if (resp[1] != 0) throw new IOException("Proxy refused the check connection");
            }
            else
            {
                SendAll(s, new byte[] { 5, 1, 2 });
                byte[] resp = ReadExact(s, 2);
                if (resp[1] != 2) throw new IOException("Proxy did not accept username/password auth");
                byte[] ub = Encoding.UTF8.GetBytes(_cfg.ProxyUser);
                byte[] pb = Encoding.UTF8.GetBytes(password);
                List<byte> auth = new List<byte>();
                auth.Add(1);
                auth.Add((byte)ub.Length); auth.AddRange(ub);
                auth.Add((byte)pb.Length); auth.AddRange(pb);
                SendAll(s, auth.ToArray());
                byte[] ar = ReadExact(s, 2);
                if (ar[1] != 0) throw new IOException("Proxy authentication failed for the check");
            }
            List<byte> req = new List<byte>();
            req.Add(5); req.Add(1); req.Add(0); req.Add(3);
            byte[] hb = Encoding.ASCII.GetBytes(host);
            req.Add((byte)hb.Length); req.AddRange(hb);
            req.Add((byte)(port >> 8)); req.Add((byte)port);
            SendAll(s, req.ToArray());
            byte[] head = ReadExact(s, 4);
            if (head[1] != 0) throw new IOException("Proxy CONNECT failed, code " + head[1]);
            if (head[3] == 1) ReadExact(s, 4);
            else if (head[3] == 3) { byte[] lb = ReadExact(s, 1); ReadExact(s, lb[0]); }
            else if (head[3] == 4) ReadExact(s, 16);
            ReadExact(s, 2);
        }

        private static void SendAll(Socket s, byte[] data)
        {
            int sent = 0;
            while (sent < data.Length)
            {
                int n = s.Send(data, sent, data.Length - sent, SocketFlags.None);
                if (n <= 0) throw new IOException("Socket closed while sending");
                sent += n;
            }
        }

        private static byte[] ReadExact(Socket s, int count)
        {
            byte[] buf = new byte[count];
            int off = 0;
            while (off < count)
            {
                int n = ProxyEngine.ReceiveWait(s, buf, off, count - off, 15000);
                if (n <= 0) throw new IOException("Socket closed while reading");
                off += n;
            }
            return buf;
        }
    }
}
