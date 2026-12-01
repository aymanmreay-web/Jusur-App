// Jusur — network state with the two roles kept strictly separate:
//   UPLINK  — the wireless adapter that actually reaches the internet
//             (has a unicast IPv4 AND a default gateway). Its address is
//             the outgoing bind; its DNS servers feed the resolver.
//   LISTEN  — loopback plus the ICS/hotspot address (192.168.137.1) when
//             this PC shares its connection onward. Listen-only, never
//             an uplink candidate: the ICS hosted-network adapter has no
//             gateway and no DNS, and picking it as "the Wi-Fi" starves
//             the resolver (the 2026-12-02 live failure).
// The monitor polls and raises Changed on any difference.
using System;
using System.Collections.Generic;
using System.Net;
using System.Net.NetworkInformation;
using System.Threading;

namespace Jusur
{
    public sealed class NetworkState
    {
        public string WifiIp = "";          // uplink IPv4 ("" = no uplink)
        public string AdapterName = "";     // uplink alias
        public string Gateway = "";         // uplink default gateway
        public List<IPAddress> DnsServers = new List<IPAddress>();
        public bool DnsFromGateway;         // DNS list is the gateway fallback
        public string HotspotIp = "";       // ICS listen address, when assigned

        public bool SameAs(NetworkState other)
        {
            if (other == null) return false;
            if (WifiIp != other.WifiIp || HotspotIp != other.HotspotIp) return false;
            if (Gateway != other.Gateway || DnsFromGateway != other.DnsFromGateway) return false;
            if (DnsServers.Count != other.DnsServers.Count) return false;
            for (int i = 0; i < DnsServers.Count; i++)
                if (!DnsServers[i].Equals(other.DnsServers[i])) return false;
            return true;
        }

        public NetworkState Clone()
        {
            NetworkState s = new NetworkState();
            s.WifiIp = WifiIp; s.AdapterName = AdapterName; s.HotspotIp = HotspotIp;
            s.Gateway = Gateway; s.DnsFromGateway = DnsFromGateway;
            s.DnsServers = new List<IPAddress>(DnsServers);
            return s;
        }
    }

    // Plain-data snapshot of one network interface — the input to the
    // pure selection function, so the role logic is testable anywhere.
    public sealed class AdapterInfo
    {
        public string Name = "";
        public string Description = "";
        public NetworkInterfaceType Type;
        public List<IPAddress> Addresses = new List<IPAddress>();
        public List<IPAddress> Gateways = new List<IPAddress>();
        public List<IPAddress> DnsServers = new List<IPAddress>();
    }

    public static class NetworkInfo
    {
        public const string IcsAddress = "192.168.137.1";

        // The ICS hosted-network adapter (Microsoft Hosted Network / Wi-Fi
        // Direct virtual adapter): it carries 192.168.137.1, its alias is
        // "Local Area Connection* N", and it has no gateway and no DNS.
        // It must never be mistaken for the uplink.
        public static bool IsIcsHosted(AdapterInfo a)
        {
            if (a == null) return false;
            foreach (IPAddress ip in a.Addresses)
                if (ip.ToString() == IcsAddress) return true;
            if (a.Name.StartsWith("Local Area Connection*", StringComparison.OrdinalIgnoreCase)) return true;
            if (a.Description.IndexOf("Hosted Network", StringComparison.OrdinalIgnoreCase) >= 0) return true;
            return false;
        }

        // Pure selection: adapters + the user's optional preferred alias →
        // the network state. No system calls, fully unit-testable.
        public static NetworkState Select(List<AdapterInfo> adapters, string preferredName)
        {
            NetworkState state = new NetworkState();
            if (adapters == null) return state;

            // Listen role: the ICS address, wherever it is assigned.
            foreach (AdapterInfo a in adapters)
            {
                foreach (IPAddress ip in a.Addresses)
                    if (ip.ToString() == IcsAddress) { state.HotspotIp = IcsAddress; break; }
                if (state.HotspotIp.Length > 0) break;
            }

            AdapterInfo uplink = null;
            // Tier 1 — the adapter the user named in settings, but only if
            // it can genuinely reach the internet (address + gateway) and
            // is not the ICS host.
            if (!string.IsNullOrEmpty(preferredName))
            {
                foreach (AdapterInfo a in adapters)
                {
                    if (IsIcsHosted(a)) continue;
                    if (a.Addresses.Count == 0 || a.Gateways.Count == 0) continue;
                    if (string.Equals(a.Name, preferredName, StringComparison.OrdinalIgnoreCase)
                        || string.Equals(a.Description, preferredName, StringComparison.OrdinalIgnoreCase))
                    { uplink = a; break; }
                }
            }
            // Tier 2 — a real wireless adapter with an address and a
            // default gateway. (The ICS virtual adapter reports itself as
            // wireless too — IsIcsHosted keeps it out.)
            if (uplink == null)
            {
                foreach (AdapterInfo a in adapters)
                {
                    if (a.Type != NetworkInterfaceType.Wireless80211) continue;
                    if (IsIcsHosted(a)) continue;
                    if (a.Addresses.Count == 0 || a.Gateways.Count == 0) continue;
                    uplink = a;
                    break;
                }
            }
            if (uplink == null) return state;   // honest "no uplink"

            state.AdapterName = uplink.Name;
            state.WifiIp = uplink.Addresses[0].ToString();
            state.Gateway = uplink.Gateways[0].ToString();
            foreach (IPAddress dns in uplink.DnsServers) state.DnsServers.Add(dns);
            if (state.DnsServers.Count == 0)
            {
                // Phone hotspots and many routers relay DNS on the gateway
                // itself; an empty DNS list must not starve the resolver.
                state.DnsServers.Add(uplink.Gateways[0]);
                state.DnsFromGateway = true;
            }
            return state;
        }

        public static NetworkState Read(JusurConfig cfg)
        {
            List<AdapterInfo> adapters = new List<AdapterInfo>();
            try
            {
                foreach (NetworkInterface ni in NetworkInterface.GetAllNetworkInterfaces())
                {
                    if (ni.OperationalStatus != OperationalStatus.Up) continue;
                    if (ni.NetworkInterfaceType == NetworkInterfaceType.Loopback) continue;
                    AdapterInfo a = new AdapterInfo();
                    a.Name = ni.Name ?? "";
                    a.Description = ni.Description ?? "";
                    a.Type = ni.NetworkInterfaceType;
                    IPInterfaceProperties props = ni.GetIPProperties();
                    foreach (UnicastIPAddressInformation ua in props.UnicastAddresses)
                    {
                        if (ua.Address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork)
                            a.Addresses.Add(ua.Address);
                    }
                    foreach (GatewayIPAddressInformation gw in props.GatewayAddresses)
                    {
                        if (gw.Address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork)
                            a.Gateways.Add(gw.Address);
                    }
                    foreach (IPAddress dns in props.DnsAddresses)
                    {
                        if (dns.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork)
                            a.DnsServers.Add(dns);
                    }
                    adapters.Add(a);
                }
            }
            catch { }
            return Select(adapters, cfg != null ? cfg.WifiAdapterName : "");
        }
    }

    public sealed class NetworkMonitor : IDisposable
    {
        private readonly JusurConfig _cfg;
        private Timer _timer;
        public NetworkState Current { get; private set; }
        public event Action<NetworkState, NetworkState> Changed;

        public NetworkMonitor(JusurConfig cfg)
        {
            _cfg = cfg;
            Current = NetworkInfo.Read(cfg);
        }

        public void Start()
        {
            _timer = new Timer(delegate (object _)
            {
                try
                {
                    NetworkState now = NetworkInfo.Read(_cfg);
                    if (!now.SameAs(Current))
                    {
                        NetworkState old = Current;
                        Current = now;
                        Action<NetworkState, NetworkState> h = Changed;
                        if (h != null) h(old, now);
                    }
                }
                catch { }
            }, null, 3000, 3000);
        }

        public void Dispose()
        {
            if (_timer != null) { _timer.Dispose(); _timer = null; }
        }
    }
}
