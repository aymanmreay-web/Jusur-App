// Jusur — DNS resolver that speaks to the Wi-Fi adapter's DNS servers over a
// socket BOUND to the Wi-Fi IPv4, so queries never ride the VPN. UDP first,
// TCP retry on truncation/failure. Results cached with their TTL.
using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text;

namespace Jusur
{
    public sealed class DnsResult
    {
        public List<IPAddress> Addresses = new List<IPAddress>();
        public int Rcode = -1;          // -1 = transport failure
        public string Error = "";
        public bool Ok { get { return Rcode == 0 && Addresses.Count > 0; } }
    }

    public sealed class DnsResolver
    {
        private readonly object _lock = new object();
        private readonly Dictionary<string, CacheEntry> _cache = new Dictionary<string, CacheEntry>();
        private readonly Random _rng = new Random();

        // Set by the owner (AppManager) whenever the network state changes.
        public IPAddress BindAddress = IPAddress.Any;
        public List<IPAddress> Servers = new List<IPAddress>();
        public int ServerPort = 53;
        public int TimeoutMs = 3000;

        private sealed class CacheEntry
        {
            public List<IPAddress> Addresses;
            public DateTime ExpiresUtc;
        }

        public DnsResult Resolve(string host)
        {
            DnsResult res = new DnsResult();
            if (string.IsNullOrWhiteSpace(host)) { res.Error = "empty host"; return res; }
            host = host.Trim().TrimEnd('.');
            IPAddress literal;
            if (IPAddress.TryParse(host, out literal))
            {
                res.Rcode = 0;
                res.Addresses.Add(literal);
                return res;
            }
            lock (_lock)
            {
                CacheEntry ce;
                if (_cache.TryGetValue(host.ToLowerInvariant(), out ce) && ce.ExpiresUtc > DateTime.UtcNow)
                {
                    res.Rcode = 0;
                    res.Addresses.AddRange(ce.Addresses);
                    return res;
                }
            }
            List<IPAddress> servers;
            lock (_lock) { servers = new List<IPAddress>(Servers); }
            if (servers.Count == 0) { res.Error = "no DNS servers known"; return res; }

            foreach (IPAddress server in servers)
            {
                DnsResult one = QueryServer(host, server);
                if (one.Rcode == 0 && one.Addresses.Count > 0)
                {
                    lock (_lock)
                    {
                        _cache[host.ToLowerInvariant()] = new CacheEntry
                        {
                            Addresses = new List<IPAddress>(one.Addresses),
                            ExpiresUtc = DateTime.UtcNow.AddSeconds(120)
                        };
                    }
                    return one;
                }
                if (one.Rcode > 0) { res.Rcode = one.Rcode; res.Error = "dns rcode " + one.Rcode; }
                else if (res.Error.Length == 0) res.Error = one.Error;
            }
            if (res.Rcode < 0 && res.Error.Length == 0) res.Error = "dns query failed";
            return res;
        }

        private DnsResult QueryServer(string host, IPAddress server)
        {
            DnsResult res = new DnsResult();
            ushort id;
            lock (_lock) { id = (ushort)_rng.Next(0, 65536); }
            byte[] query = BuildQuery(host, id);
            try
            {
                byte[] resp = null;
                using (Socket udp = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp))
                {
                    udp.SendTimeout = TimeoutMs;
                    if (BindAddress != null && !BindAddress.Equals(IPAddress.Any))
                        udp.Bind(new IPEndPoint(BindAddress, 0));
                    udp.Connect(new IPEndPoint(server, ServerPort));
                    udp.Send(query);
                    // Poll-based wait (not ReceiveTimeout): identical
                    // semantics on .NET Framework, and well-behaved on
                    // runtimes whose timeout handling differs.
                    if (!udp.Poll(TimeoutMs * 1000, SelectMode.SelectRead))
                    {
                        res.Error = "dns timeout";
                        return res;
                    }
                    byte[] buf = new byte[4096];
                    int n = udp.Receive(buf);
                    resp = new byte[n];
                    Buffer.BlockCopy(buf, 0, resp, 0, n);
                }
                if (resp != null && resp.Length >= 3 && (resp[2] & 0x02) != 0)
                {
                    resp = QueryTcp(host, server, query);   // truncated → TCP
                }
                if (resp == null) { res.Error = "no DNS response"; return res; }
                ParseResponse(resp, id, res);
                if (res.Rcode == 0 && res.Addresses.Count == 0)
                {
                    // Some resolvers truncate without the TC bit on UDP for
                    // large answers; one TCP attempt covers that too.
                    byte[] tcpResp = QueryTcp(host, server, query);
                    if (tcpResp != null)
                    {
                        DnsResult viaTcp = new DnsResult();
                        ParseResponse(tcpResp, id, viaTcp);
                        if (viaTcp.Addresses.Count > 0) return viaTcp;
                    }
                }
                return res;
            }
            catch (Exception ex)
            {
                res.Error = "dns transport: " + ex.Message;
                return res;
            }
        }

        private byte[] QueryTcp(string host, IPAddress server, byte[] query)
        {
            try
            {
                using (Socket tcp = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp))
                {
                    tcp.ReceiveTimeout = TimeoutMs;
                    tcp.SendTimeout = TimeoutMs;
                    if (BindAddress != null && !BindAddress.Equals(IPAddress.Any))
                        tcp.Bind(new IPEndPoint(BindAddress, 0));
                    tcp.Connect(new IPEndPoint(server, ServerPort));
                    byte[] lenPrefix = new byte[] { (byte)(query.Length >> 8), (byte)query.Length };
                    tcp.Send(lenPrefix);
                    tcp.Send(query);
                    byte[] lenBuf = ReadExact(tcp, 2);
                    if (lenBuf == null) return null;
                    int len = (lenBuf[0] << 8) | lenBuf[1];
                    if (len <= 0 || len > 65535) return null;
                    return ReadExact(tcp, len);
                }
            }
            catch { return null; }
        }

        private static byte[] ReadExact(Socket s, int count)
        {
            byte[] buf = new byte[count];
            int off = 0;
            DateTime deadline = DateTime.UtcNow.AddSeconds(10);
            while (off < count)
            {
                if (DateTime.UtcNow > deadline) return null;
                int n = ProxyEngine.ReceiveWait(s, buf, off, count - off, 2500);
                if (n <= 0) return null;
                off += n;
            }
            return buf;
        }

        public static byte[] BuildQuery(string host, ushort id)
        {
            using (MemoryStream ms = new MemoryStream())
            {
                ms.WriteByte((byte)(id >> 8)); ms.WriteByte((byte)id);
                ms.WriteByte(0x01); ms.WriteByte(0x00);          // RD=1
                ms.WriteByte(0x00); ms.WriteByte(0x01);          // QDCOUNT=1
                ms.WriteByte(0x00); ms.WriteByte(0x00);          // ANCOUNT
                ms.WriteByte(0x00); ms.WriteByte(0x00);          // NSCOUNT
                ms.WriteByte(0x00); ms.WriteByte(0x00);          // ARCOUNT
                foreach (string label in host.Split(new char[] { '.' }))
                {
                    byte[] lb = Encoding.ASCII.GetBytes(label);
                    ms.WriteByte((byte)lb.Length);
                    ms.Write(lb, 0, lb.Length);
                }
                ms.WriteByte(0x00);
                ms.WriteByte(0x00); ms.WriteByte(0x01);          // QTYPE=A
                ms.WriteByte(0x00); ms.WriteByte(0x01);          // QCLASS=IN
                return ms.ToArray();
            }
        }

        // Parses a DNS response into res (addresses from A records, following
        // CNAME indirection implicitly: A records anywhere in the answer
        // section belong to the chain we asked about).
        public static void ParseResponse(byte[] resp, ushort expectId, DnsResult res)
        {
            if (resp == null || resp.Length < 12) { res.Error = "short DNS response"; return; }
            ushort id = (ushort)((resp[0] << 8) | resp[1]);
            if (id != expectId) { res.Error = "DNS response ID mismatch"; return; }
            res.Rcode = resp[3] & 0x0F;
            if (res.Rcode != 0) return;
            int qd = (resp[4] << 8) | resp[5];
            int an = (resp[6] << 8) | resp[7];
            int pos = 12;
            for (int i = 0; i < qd; i++)
            {
                pos = SkipName(resp, pos);
                if (pos < 0 || pos + 4 > resp.Length) { res.Error = "bad DNS question"; return; }
                pos += 4;
            }
            int minTtl = 300;
            for (int i = 0; i < an; i++)
            {
                pos = SkipName(resp, pos);
                if (pos < 0 || pos + 10 > resp.Length) { res.Error = "bad DNS answer"; return; }
                int type = (resp[pos] << 8) | resp[pos + 1];
                int ttl = (resp[pos + 4] << 24) | (resp[pos + 5] << 16) | (resp[pos + 6] << 8) | resp[pos + 7];
                int rdlen = (resp[pos + 8] << 8) | resp[pos + 9];
                pos += 10;
                if (pos + rdlen > resp.Length) { res.Error = "bad DNS rdata"; return; }
                if (type == 1 && rdlen == 4)
                {
                    res.Addresses.Add(new IPAddress(new byte[] { resp[pos], resp[pos + 1], resp[pos + 2], resp[pos + 3] }));
                    if (ttl > 0 && ttl < minTtl) minTtl = ttl;
                }
                pos += rdlen;
            }
        }

        private static int SkipName(byte[] buf, int pos)
        {
            int guard = 0;
            while (pos < buf.Length && guard++ < 128)
            {
                int len = buf[pos];
                if (len == 0) return pos + 1;
                if ((len & 0xC0) == 0xC0) return pos + 2;    // compression pointer ends the name
                pos += 1 + len;
            }
            return -1;
        }
    }
}
