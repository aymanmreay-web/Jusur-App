// Jusur — built-in proxy engine: SOCKS5 (1080) + HTTP CONNECT (808).
// Outgoing sockets are BOUND to the current Wi-Fi IPv4 so traffic physically
// leaves via Wi-Fi, never via the VPN. DNS is resolved over the Wi-Fi path.
// Fail-closed: any error ends the connection; there is no direct fallback.
using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading;

namespace Jusur
{
    public sealed class ProxyEngine : IDisposable
    {
        private readonly JusurConfig _cfg;
        private readonly string _dataDir;
        private readonly RotatingLog _log;
        private readonly List<TcpListener> _listeners = new List<TcpListener>();
        private readonly object _lock = new object();
        private Thread _statusThread;
        private volatile bool _running;
        private volatile bool _disposed;

        private int _active;
        private long _todayConnections;
        private long _todayBytes;
        private DateTime _counterDay = DateTime.Now.Date;

        private readonly Dictionary<string, AuthFailWindow> _authFails = new Dictionary<string, AuthFailWindow>();

        public DnsResolver Dns = new DnsResolver();
        public IPAddress OutgoingIp = IPAddress.Any;
        public IPAddress HotspotIp;                 // null when not assigned
        public string LastError = "";
        public Action<string, string> OnEvent;      // (type, detail) → EventStore bridge

        private sealed class AuthFailWindow { public int Count; public DateTime WindowStartUtc; }

        public ProxyEngine(JusurConfig cfg, string dataDir)
        {
            _cfg = cfg;
            _dataDir = dataDir;
            _log = new RotatingLog(Path.Combine(dataDir, "proxy.jsonl"), 5L * 1024 * 1024, 3);
        }

        public bool IsRunning { get { return _running; } }
        public int ActiveConnections { get { return _active; } }

        public long TodayConnections { get { RollDay(); return Interlocked.Read(ref _todayConnections); } }
        public long TodayBytes { get { RollDay(); return Interlocked.Read(ref _todayBytes); } }

        private void RollDay()
        {
            if (DateTime.Now.Date != _counterDay)
            {
                lock (_lock)
                {
                    if (DateTime.Now.Date != _counterDay)
                    {
                        _counterDay = DateTime.Now.Date;
                        Interlocked.Exchange(ref _todayConnections, 0);
                        Interlocked.Exchange(ref _todayBytes, 0);
                    }
                }
            }
        }

        public List<IPAddress> ListenAddresses()
        {
            List<IPAddress> list = new List<IPAddress> { IPAddress.Loopback };
            if (HotspotIp != null && !HotspotIp.Equals(IPAddress.Loopback)) list.Add(HotspotIp);
            return list;
        }

        // One bind attempt: returns true when the listeners are up;
        // retryableFailure is set when the failure is a transient
        // address-in-use (the previous instance's listeners have not
        // been released by the OS yet — the 1.0.3 update relaunch died
        // on exactly this, 2026-12-02 03:21). Pure driver, selftested.
        public delegate bool BindAttempt(out bool retryableFailure);

        public static bool RunBindWithRetry(BindAttempt attempt, int timeoutMs, int stepMs)
        {
            System.Diagnostics.Stopwatch sw = System.Diagnostics.Stopwatch.StartNew();
            while (true)
            {
                bool retryable;
                if (attempt(out retryable)) return true;
                if (!retryable) return false;
                if (sw.ElapsedMilliseconds >= timeoutMs) return false;
                Thread.Sleep(stepMs);
            }
        }

        public bool Start()
        {
            lock (_lock)
            {
                if (_running) return true;
                // _running MUST be set before the accept threads start:
                // they test it as their loop condition, and a thread that
                // gets scheduled first would otherwise exit forever.
                _running = true;
                bool bound = RunBindWithRetry(delegate (out bool retryable)
                {
                    try
                    {
                        StartListenersLocked();
                        retryable = false;
                        return true;
                    }
                    catch (SocketException ex)
                    {
                        StopListenersLocked();
                        LastError = ex.Message;
                        retryable = ex.SocketErrorCode == SocketError.AddressAlreadyInUse;
                        return false;
                    }
                    catch (Exception ex)
                    {
                        StopListenersLocked();
                        LastError = ex.Message;
                        retryable = false;
                        return false;
                    }
                }, 10000, 400);
                if (!bound)
                {
                    _running = false;
                    StopListenersLocked();
                    return false;
                }
                LastError = "";
                _statusThread = new Thread(StatusLoop) { IsBackground = true, Name = "JusurProxyStatus" };
                _statusThread.Start();
                return true;
            }
        }

        public void Stop()
        {
            lock (_lock)
            {
                _running = false;
                StopListenersLocked();
            }
        }

        // Called when the hotspot/ICS address appears or disappears.
        public void RefreshListeners()
        {
            lock (_lock)
            {
                if (!_running) return;
                StopListenersLocked();
                try { StartListenersLocked(); }
                catch (Exception ex) { LastError = ex.Message; }
            }
        }

        private void StartListenersLocked()
        {
            foreach (IPAddress addr in ListenAddresses())
            {
                TcpListener socks = new TcpListener(addr, _cfg.SocksPort);
                socks.Start();
                _listeners.Add(socks);
                BeginAccept(socks, true);
                TcpListener http = new TcpListener(addr, _cfg.HttpPort);
                http.Start();
                _listeners.Add(http);
                BeginAccept(http, false);
            }
        }

        private void StopListenersLocked()
        {
            foreach (TcpListener l in _listeners) { try { l.Stop(); } catch { } }
            _listeners.Clear();
        }

        private void BeginAccept(TcpListener listener, bool isSocks)
        {
            Thread t = new Thread(delegate ()
            {
                while (_running)
                {
                    Socket s;
                    try { s = listener.AcceptSocket(); }
                    catch { if (_running) Thread.Sleep(200); break; }
                    if (Interlocked.Increment(ref _active) > 256)
                    {
                        Interlocked.Decrement(ref _active);
                        try { s.Close(); } catch { }
                        LogConn(isSocks ? "socks5" : "http", RemoteOf(s), "", "too_many_connections", 0, 0, 0, -1, "");
                        continue;
                    }
                    Thread h = new Thread(delegate ()
                    {
                        try
                        {
                            if (isSocks) HandleSocks(s); else HandleHttp(s);
                        }
                        catch { }
                        finally
                        {
                            try { s.Close(); } catch { }
                            Interlocked.Decrement(ref _active);
                        }
                    }) { IsBackground = true };
                    h.Start();
                }
            }) { IsBackground = true, Name = isSocks ? "JusurSocksAccept" : "JusurHttpAccept" };
            t.Start();
        }

        private static string RemoteOf(Socket s)
        {
            try { IPEndPoint ep = s.RemoteEndPoint as IPEndPoint; return ep != null ? ep.ToString() : ""; }
            catch { return ""; }
        }

        // ---------------- SOCKS5 ----------------
        private void HandleSocks(Socket client)
        {
            DateTime started = DateTime.UtcNow;
            string clientEp = RemoteOf(client);
            string targetDesc = "";
            string result = "ok";
            string errorDetail = "";
            int rcode = -1;
            long up = 0, down = 0;
            try
            {
                if (!SocksAuth(client, clientEp)) { result = "auth_failed"; return; }
                byte[] req = ReadExact(client, 4, 15000);
                if (req == null || req[0] != 5) { result = "bad_request"; return; }
                byte cmd = req[1];
                byte atyp = req[3];
                string host = null;
                IPAddress ip = null;
                int port;
                if (atyp == 1)
                {
                    byte[] b = ReadExact(client, 4, 15000); if (b == null) { result = "bad_request"; return; }
                    ip = new IPAddress(b);
                    host = ip.ToString();
                }
                else if (atyp == 3)
                {
                    byte[] lb = ReadExact(client, 1, 15000); if (lb == null) { result = "bad_request"; return; }
                    byte[] b = ReadExact(client, lb[0], 15000); if (b == null) { result = "bad_request"; return; }
                    host = Encoding.ASCII.GetString(b);
                }
                else if (atyp == 4)
                {
                    ReadExact(client, 16, 15000);
                    byte[] pb = ReadExact(client, 2, 15000); if (pb == null) { result = "bad_request"; return; }
                    SocksReply(client, 8);
                    result = "ipv6_unsupported";
                    return;
                }
                else { result = "bad_request"; return; }
                byte[] pbb = ReadExact(client, 2, 15000); if (pbb == null) { result = "bad_request"; return; }
                port = (pbb[0] << 8) | pbb[1];
                targetDesc = host + ":" + port;
                if (cmd != 1) { SocksReply(client, 7); result = "unsupported_command"; return; }

                List<IPAddress> targets;
                if (ip != null) targets = new List<IPAddress> { ip };
                else
                {
                    DnsResult dns = Dns.Resolve(host);
                    rcode = dns.Rcode;
                    if (!dns.Ok) { SocksReply(client, 4); result = "dns_error"; errorDetail = dns.Error; return; }
                    targets = dns.Addresses;
                }
                foreach (IPAddress t in targets)
                {
                    if (!TargetAllowed(t))
                    {
                        SocksReply(client, 2);
                        result = "blocked_destination";
                        RaiseEvent("blocked_destination", targetDesc);
                        return;
                    }
                }
                Socket remote = ConnectOutgoing(targets, port, ref result);
                if (remote == null) { SocksReply(client, 5); return; }
                using (remote)
                {
                    SocksReply(client, 0, remote.LocalEndPoint as IPEndPoint);
                    RollDay();
                    Interlocked.Increment(ref _todayConnections);
                    Relay(client, remote, ref up, ref down);
                }
            }
            catch { if (result == "ok") result = "error"; }
            finally
            {
                LogConn("socks5", clientEp, targetDesc, result, (long)(DateTime.UtcNow - started).TotalMilliseconds, up, down, rcode, errorDetail);
            }
        }

        private bool SocksAuth(Socket client, string clientEp)
        {
            byte[] head = ReadExact(client, 2, 15000);
            if (head == null || head[0] != 5) return false;
            byte[] methods = ReadExact(client, head[1], 15000);
            if (methods == null) return false;
            bool hasNone = false, hasUserPass = false;
            foreach (byte m in methods) { if (m == 0) hasNone = true; if (m == 2) hasUserPass = true; }
            string password = _cfg.HasProxyPassword ? _cfg.GetProxyPassword() : "";
            if (string.IsNullOrEmpty(password))
            {
                if (!hasNone) { client.Send(new byte[] { 5, 0xFF }); return false; }
                client.Send(new byte[] { 5, 0 });
                return true;
            }
            string srcIp = "";
            try { IPEndPoint ep = client.RemoteEndPoint as IPEndPoint; if (ep != null) srcIp = ep.Address.ToString(); } catch { }
            if (IsAuthThrottled(srcIp)) { client.Send(new byte[] { 5, 0xFF }); return false; }
            if (!hasUserPass) { client.Send(new byte[] { 5, 0xFF }); NoteAuthFail(srcIp); return false; }
            client.Send(new byte[] { 5, 2 });
            byte[] ah = ReadExact(client, 2, 15000);
            if (ah == null || ah[0] != 1) { NoteAuthFail(srcIp); return false; }
            byte[] ub = ReadExact(client, ah[1], 15000); if (ub == null) { NoteAuthFail(srcIp); return false; }
            string user = Encoding.UTF8.GetString(ub);
            byte[] pl = ReadExact(client, 1, 15000); if (pl == null) { NoteAuthFail(srcIp); return false; }
            byte[] pb = ReadExact(client, pl[0], 15000); if (pb == null) { NoteAuthFail(srcIp); return false; }
            string pass = Encoding.UTF8.GetString(pb);
            bool ok = FixedTimeEquals(user, _cfg.ProxyUser) & FixedTimeEquals(pass, password);
            client.Send(new byte[] { 1, (byte)(ok ? 0 : 1) });
            if (!ok)
            {
                NoteAuthFail(srcIp);
                RaiseEvent("proxy_auth_failed", clientEp);
            }
            return ok;
        }

        private void SocksReply(Socket client, byte code) { SocksReply(client, code, null); }

        private void SocksReply(Socket client, byte code, IPEndPoint bound)
        {
            byte[] addr = new byte[] { 127, 0, 0, 1 };
            int port = 0;
            if (bound != null && bound.Address != null)
            {
                byte[] b = bound.Address.GetAddressBytes();
                if (b.Length == 4) addr = b;
                port = bound.Port;
            }
            byte[] reply = new byte[10];
            reply[0] = 5; reply[1] = code; reply[2] = 0; reply[3] = 1;
            Buffer.BlockCopy(addr, 0, reply, 4, 4);
            reply[8] = (byte)(port >> 8); reply[9] = (byte)port;
            try { client.Send(reply); } catch { }
        }

        // ---------------- HTTP CONNECT ----------------
        private void HandleHttp(Socket client)
        {
            DateTime started = DateTime.UtcNow;
            string clientEp = RemoteOf(client);
            string targetDesc = "";
            string result = "ok";
            string errorDetail = "";
            int rcode = -1;
            long up = 0, down = 0;
            try
            {
                string headerText = ReadHttpHeaders(client);
                if (headerText == null) { result = "bad_request"; return; }
                string firstLine = headerText.Split(new string[] { "\r\n" }, StringSplitOptions.None)[0];
                string[] parts = firstLine.Split(new char[] { ' ' });
                if (parts.Length < 3 || !string.Equals(parts[0], "CONNECT", StringComparison.OrdinalIgnoreCase))
                {
                    SendHttp(client, "405 Method Not Allowed", "Only CONNECT is supported.");
                    result = "plain_http_closed";
                    return;
                }
                if (!HttpAuthOk(headerText))
                {
                    SendHttp(client, "407 Proxy Authentication Required", "Authentication required.");
                    result = "auth_failed";
                    RaiseEvent("proxy_auth_failed", clientEp);
                    return;
                }
                string authority = parts[1];
                int colon = authority.LastIndexOf(':');
                if (colon <= 0) { SendHttp(client, "400 Bad Request", "Bad authority."); result = "bad_request"; return; }
                string host = authority.Substring(0, colon).Trim('[', ']');
                int port;
                if (!int.TryParse(authority.Substring(colon + 1), out port)) { SendHttp(client, "400 Bad Request", "Bad port."); result = "bad_request"; return; }
                targetDesc = host + ":" + port;
                IPAddress literal;
                List<IPAddress> targets;
                if (IPAddress.TryParse(host, out literal))
                {
                    if (literal.AddressFamily == AddressFamily.InterNetworkV6)
                    {
                        SendHttp(client, "400 Bad Request", "IPv6 targets are not supported.");
                        result = "ipv6_unsupported";
                        return;
                    }
                    targets = new List<IPAddress> { literal };
                }
                else
                {
                    DnsResult dns = Dns.Resolve(host);
                    rcode = dns.Rcode;
                    if (!dns.Ok) { SendHttp(client, "502 Bad Gateway", "DNS failed."); result = "dns_error"; errorDetail = dns.Error; return; }
                    targets = dns.Addresses;
                }
                foreach (IPAddress t in targets)
                {
                    if (!TargetAllowed(t))
                    {
                        SendHttp(client, "403 Forbidden", "Destination blocked by policy.");
                        result = "blocked_destination";
                        RaiseEvent("blocked_destination", targetDesc);
                        return;
                    }
                }
                Socket remote = ConnectOutgoing(targets, port, ref result);
                if (remote == null) { SendHttp(client, "502 Bad Gateway", "Connect failed."); return; }
                using (remote)
                {
                    SendHttp(client, "200 Connection Established", null);
                    RollDay();
                    Interlocked.Increment(ref _todayConnections);
                    Relay(client, remote, ref up, ref down);
                }
            }
            catch { if (result == "ok") result = "error"; }
            finally
            {
                LogConn("http", clientEp, targetDesc, result, (long)(DateTime.UtcNow - started).TotalMilliseconds, up, down, rcode, errorDetail);
            }
        }

        private bool HttpAuthOk(string headers)
        {
            string password = _cfg.HasProxyPassword ? _cfg.GetProxyPassword() : "";
            if (string.IsNullOrEmpty(password)) return true;
            foreach (string line in headers.Split(new string[] { "\r\n" }, StringSplitOptions.None))
            {
                int colon = line.IndexOf(':');
                if (colon <= 0) continue;
                if (!string.Equals(line.Substring(0, colon).Trim(), "Proxy-Authorization", StringComparison.OrdinalIgnoreCase)) continue;
                string val = line.Substring(colon + 1).Trim();
                if (!val.StartsWith("Basic ", StringComparison.OrdinalIgnoreCase)) return false;
                try
                {
                    string decoded = Encoding.UTF8.GetString(Convert.FromBase64String(val.Substring(6).Trim()));
                    int sep = decoded.IndexOf(':');
                    if (sep < 0) return false;
                    return FixedTimeEquals(decoded.Substring(0, sep), _cfg.ProxyUser) &
                           FixedTimeEquals(decoded.Substring(sep + 1), password);
                }
                catch { return false; }
            }
            return false;
        }

        private static void SendHttp(Socket client, string status, string body)
        {
            StringBuilder sb = new StringBuilder();
            sb.Append("HTTP/1.1 ").Append(status).Append("\r\n");
            sb.Append("Proxy-Agent: Jusur\r\n");
            if (body != null)
            {
                byte[] bb = Encoding.UTF8.GetBytes(body);
                sb.Append("Content-Type: text/plain; charset=utf-8\r\n");
                sb.Append("Content-Length: ").Append(bb.Length).Append("\r\n");
                sb.Append("Connection: close\r\n\r\n");
                sb.Append(body);
            }
            else sb.Append("\r\n");
            try { client.Send(Encoding.UTF8.GetBytes(sb.ToString())); } catch { }
        }

        private string ReadHttpHeaders(Socket client)
        {
            byte[] buf = new byte[16384];
            int used = 0;
            while (used < buf.Length)
            {
                int n = ReceiveWait(client, buf, used, buf.Length - used, 15000);
                if (n <= 0) return null;
                used += n;
                string soFar = Encoding.ASCII.GetString(buf, 0, used);
                int idx = soFar.IndexOf("\r\n\r\n");
                if (idx >= 0) return soFar.Substring(0, idx);
            }
            return null;
        }

        // ---------------- shared data path ----------------
        public bool TargetAllowed(IPAddress ip)
        {
            if (_cfg.AllowPrivateTargets) return true;
            return !IsPrivateOrReserved(ip);
        }

        public static bool IsPrivateOrReserved(IPAddress ip)
        {
            if (ip == null) return true;
            if (ip.AddressFamily == AddressFamily.InterNetworkV6) return true; // v6 unsupported → treated as blocked
            byte[] b = ip.GetAddressBytes();
            if (b.Length != 4) return true;
            if (b[0] == 127) return true;                                   // loopback
            if (b[0] == 10) return true;                                    // 10/8
            if (b[0] == 172 && b[1] >= 16 && b[1] <= 31) return true;       // 172.16/12
            if (b[0] == 192 && b[1] == 168) return true;                    // 192.168/16
            if (b[0] == 169 && b[1] == 254) return true;                    // link-local
            if (b[0] == 100 && b[1] >= 64 && b[1] <= 127) return true;      // CGNAT 100.64/10
            if (b[0] == 0) return true;                                     // 0/8
            if (b[0] >= 224) return true;                                   // multicast + reserved
            if (b[0] == 192 && b[1] == 0 && b[2] == 0) return true;         // 192.0.0/24
            if (b[0] == 198 && (b[1] == 18 || b[1] == 19)) return true;     // benchmarking 198.18/15
            return false;
        }

        private Socket ConnectOutgoing(List<IPAddress> targets, int port, ref string result)
        {
            foreach (IPAddress t in targets)
            {
                Socket s = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
                try
                {
                    if (OutgoingIp != null && !OutgoingIp.Equals(IPAddress.Any))
                        s.Bind(new IPEndPoint(OutgoingIp, 0));
                    IAsyncResult ar = s.BeginConnect(new IPEndPoint(t, port), null, null);
                    if (!ar.AsyncWaitHandle.WaitOne(5000))
                    {
                        try { s.Close(); } catch { }
                        result = "connect_timeout";
                        continue;
                    }
                    s.EndConnect(ar);
                    return s;
                }
                catch
                {
                    try { s.Close(); } catch { }
                    result = "connect_failed";
                }
            }
            if (result == "ok") result = "connect_failed";
            return null;
        }

        private void Relay(Socket client, Socket remote, ref long up, ref long down)
        {
            // Idle timeout 300 s in each direction, enforced by ReceiveWait
            // deadlines. A clean EOF half-closes the other direction and the
            // remaining direction keeps flowing until its own EOF/timeout.
            long upLocal = 0;
            Thread t = new Thread(delegate ()
            {
                byte[] buf = new byte[65536];
                try
                {
                    int n;
                    while ((n = ReceiveWait(client, buf, 0, buf.Length, 300000)) > 0)
                    {
                        SendAll(remote, buf, n);
                        upLocal += n;
                    }
                }
                catch { }
                try { remote.Shutdown(SocketShutdown.Send); } catch { }
            }) { IsBackground = true };
            t.Start();
            byte[] buf2 = new byte[65536];
            long downLocal = 0;
            try
            {
                int n;
                while ((n = ReceiveWait(remote, buf2, 0, buf2.Length, 300000)) > 0)
                {
                    SendAll(client, buf2, n);
                    downLocal += n;
                }
            }
            catch { }
            try { client.Shutdown(SocketShutdown.Send); } catch { }
            t.Join(3000);
            up = upLocal; down = downLocal;
            Interlocked.Add(ref _todayBytes, up + down);
        }

        private static void SendAll(Socket s, byte[] buf, int count)
        {
            int sent = 0;
            while (sent < count)
            {
                int n = s.Send(buf, sent, count - sent, SocketFlags.None);
                if (n <= 0) throw new SocketException();
                sent += n;
            }
        }

        // Receive with an overall deadline, Poll-based: a spurious
        // WouldBlock from any runtime's timeout machinery can never kill a
        // healthy connection — we wait for readability, then read.
        // Returns bytes read (>0), 0 on clean close, -1 on timeout/error.
        public static int ReceiveWait(Socket s, byte[] buf, int off, int count, int timeoutMs)
        {
            DateTime deadline = DateTime.UtcNow.AddMilliseconds(timeoutMs);
            while (true)
            {
                int remaining = (int)(deadline - DateTime.UtcNow).TotalMilliseconds;
                if (remaining <= 0) return -1;
                bool ready;
                try { ready = s.Poll(Math.Min(remaining, 250) * 1000, SelectMode.SelectRead); }
                catch { return -1; }
                if (!ready) continue;
                try
                {
                    return s.Receive(buf, off, count, SocketFlags.None);
                }
                catch (SocketException ex)
                {
                    if (ex.SocketErrorCode == SocketError.WouldBlock || ex.SocketErrorCode == SocketError.TimedOut)
                        continue;
                    return -1;
                }
                catch { return -1; }
            }
        }

        private static byte[] ReadExact(Socket s, int count, int timeoutMs)
        {
            byte[] buf = new byte[count];
            int off = 0;
            DateTime deadline = DateTime.UtcNow.AddMilliseconds(timeoutMs);
            while (off < count)
            {
                int remaining = (int)(deadline - DateTime.UtcNow).TotalMilliseconds;
                if (remaining <= 0) return null;
                int n = ReceiveWait(s, buf, off, count - off, remaining);
                if (n <= 0) return null;
                off += n;
            }
            return buf;
        }

        public static bool FixedTimeEquals(string a, string b)
        {
            if (a == null) a = "";
            if (b == null) b = "";
            byte[] ba = Encoding.UTF8.GetBytes(a);
            byte[] bb = Encoding.UTF8.GetBytes(b);
            int diff = ba.Length ^ bb.Length;
            int max = Math.Max(ba.Length, bb.Length);
            for (int i = 0; i < max; i++)
            {
                byte x = i < ba.Length ? ba[i] : (byte)0;
                byte y = i < bb.Length ? bb[i] : (byte)0;
                diff |= x ^ y;
            }
            return diff == 0;
        }

        // ---------------- auth throttle ----------------
        private bool IsAuthThrottled(string srcIp)
        {
            if (string.IsNullOrEmpty(srcIp)) return false;
            lock (_lock)
            {
                AuthFailWindow w;
                if (!_authFails.TryGetValue(srcIp, out w)) return false;
                if ((DateTime.UtcNow - w.WindowStartUtc).TotalSeconds > 60) { _authFails.Remove(srcIp); return false; }
                return w.Count >= 5;
            }
        }

        private void NoteAuthFail(string srcIp)
        {
            if (string.IsNullOrEmpty(srcIp)) return;
            lock (_lock)
            {
                AuthFailWindow w;
                if (!_authFails.TryGetValue(srcIp, out w) || (DateTime.UtcNow - w.WindowStartUtc).TotalSeconds > 60)
                {
                    w = new AuthFailWindow { Count = 0, WindowStartUtc = DateTime.UtcNow };
                    _authFails[srcIp] = w;
                }
                w.Count++;
            }
        }

        // ---------------- logging / status ----------------
        private void RaiseEvent(string type, string detail)
        {
            try { if (OnEvent != null) OnEvent(type, detail); } catch { }
        }

        private void LogConn(string proto, string client, string target, string result, long durMs, long up, long down, int rcode, string error)
        {
            StringBuilder sb = new StringBuilder();
            sb.Append("{\"ts\":").Append(Json.Q(DateTime.UtcNow.ToString("o", CultureInfo.InvariantCulture)));
            sb.Append(",\"proto\":").Append(Json.Q(proto));
            sb.Append(",\"client\":").Append(Json.Q(client ?? ""));
            sb.Append(",\"target\":").Append(Json.Q(target ?? ""));
            sb.Append(",\"result\":").Append(Json.Q(result ?? ""));
            sb.Append(",\"dur_ms\":").Append(durMs);
            sb.Append(",\"up\":").Append(up);
            sb.Append(",\"down\":").Append(down);
            if (rcode >= 0) sb.Append(",\"rcode\":").Append(rcode);
            if (!string.IsNullOrEmpty(error)) sb.Append(",\"error\":").Append(Json.Q(error));
            sb.Append("}");
            _log.AppendLine(sb.ToString());
        }

        private void StatusLoop()
        {
            while (_running && !_disposed)
            {
                try
                {
                    StringBuilder sb = new StringBuilder();
                    sb.Append("{\r\n");
                    sb.Append("  \"running\": true,\r\n");
                    sb.Append("  \"socksPort\": ").Append(_cfg.SocksPort).Append(",\r\n");
                    sb.Append("  \"httpPort\": ").Append(_cfg.HttpPort).Append(",\r\n");
                    sb.Append("  \"outgoingIp\": ").Append(Json.Q(OutgoingIp != null ? OutgoingIp.ToString() : "")).Append(",\r\n");
                    sb.Append("  \"active\": ").Append(_active).Append(",\r\n");
                    sb.Append("  \"todayConnections\": ").Append(TodayConnections).Append(",\r\n");
                    sb.Append("  \"todayBytes\": ").Append(TodayBytes).Append(",\r\n");
                    sb.Append("  \"updatedUtc\": ").Append(Json.Q(DateTime.UtcNow.ToString("o", CultureInfo.InvariantCulture))).Append("\r\n}");
                    AtomicFile.WriteAllText(Path.Combine(_dataDir, "proxy-status.json"), sb.ToString());
                }
                catch { }
                for (int i = 0; i < 20 && _running; i++) Thread.Sleep(100);
            }
        }

        public void Dispose()
        {
            _disposed = true;
            Stop();
        }
    }
}
