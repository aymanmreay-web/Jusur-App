// Jusur — firewall lock via the Windows Firewall COM API (HNetCfg), plus
// the data-directory ACL. The lock is a BLOCK rule per package executable
// whose remote-address list is the exact complement of the proxy addresses:
// the app can reach ONLY the proxy endpoints; everything else is blocked.
// Jusur-Proxy-Inbound-Block keeps the proxy ports unreachable from the LAN.
using System;
using System.Collections;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Security.AccessControl;
using System.Security.Principal;

namespace Jusur
{
    public sealed class FirewallLock
    {
        public const string InboundBlockName = "Jusur-Proxy-Inbound-Block";
        private const int NET_FW_RULE_DIR_IN = 1;
        private const int NET_FW_RULE_DIR_OUT = 2;
        private const int NET_FW_ACTION_BLOCK = 0;
        private const int NET_FW_IP_PROTOCOL_TCP = 6;
        private const int NET_FW_PROFILE_ALL = 2147483647;

        private readonly JusurConfig _cfg;

        public FirewallLock(JusurConfig cfg) { _cfg = cfg; }

        public static string LockPrefix(string which) { return "Jusur-Lock-" + which + "-"; }

        // ---- complement ranges (pure math — unit-tested by --selftest) ----
        public static string BuildRemoteRanges(IList<IPAddress> allowedV4)
        {
            List<uint> allowed = new List<uint>();
            foreach (IPAddress ip in allowedV4)
            {
                if (ip == null) continue;
                byte[] b = ip.GetAddressBytes();
                if (b.Length != 4) continue;
                uint v = ((uint)b[0] << 24) | ((uint)b[1] << 16) | ((uint)b[2] << 8) | b[3];
                if (!allowed.Contains(v)) allowed.Add(v);
            }
            allowed.Sort();
            List<string> ranges = new List<string>();
            uint cursor = 0;
            foreach (uint a in allowed)
            {
                if (a > cursor) ranges.Add(FormatRange(cursor, a - 1));
                if (a == uint.MaxValue) { cursor = uint.MaxValue; break; }
                cursor = a + 1;
            }
            if (cursor <= uint.MaxValue && (allowed.Count == 0 || allowed[allowed.Count - 1] != uint.MaxValue))
                ranges.Add(FormatRange(cursor, uint.MaxValue));
            // IPv6: block everything except ::1 (loopback), exact complement.
            ranges.Add("::-::");
            ranges.Add("::2-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff");
            return string.Join(",", ranges.ToArray());
        }

        private static string FormatRange(uint start, uint end)
        {
            if (start == end) return IpToString(start);
            return IpToString(start) + "-" + IpToString(end);
        }

        private static string IpToString(uint v)
        {
            return ((v >> 24) & 0xFF) + "." + ((v >> 16) & 0xFF) + "." + ((v >> 8) & 0xFF) + "." + (v & 0xFF);
        }

        // ---- rule management ----
        private static dynamic GetPolicy()
        {
            Type t = Type.GetTypeFromProgID("HNetCfg.FwPolicy2");
            if (t == null) throw new InvalidOperationException("HNetCfg.FwPolicy2 not available");
            return Activator.CreateInstance(t);
        }

        private static dynamic NewRule()
        {
            Type t = Type.GetTypeFromProgID("HNetCfg.FwRule");
            if (t == null) throw new InvalidOperationException("HNetCfg.FwRule not available");
            return Activator.CreateInstance(t);
        }

        public bool ApplyPackageLock(WaPackage pkg, IList<IPAddress> allowedTargets, out string error)
        {
            error = "";
            try
            {
                RemoveByPrefix(LockPrefix(pkg.Which));
                // The package object normally carries the verified main
                // folder. If that folder turns out to hold no executables
                // (a resource split package slipped through), walk the
                // family's other verified candidates before giving up —
                // and if all fail, name every folder that was tried.
                List<WaPackage> candidates = new List<WaPackage>();
                candidates.Add(pkg);
                foreach (WaPackage alt in Packages.FindAllVerified(pkg.Which))
                {
                    bool dup = false;
                    foreach (WaPackage c in candidates)
                    {
                        if (string.Equals(c.InstallLocation, alt.InstallLocation, StringComparison.OrdinalIgnoreCase))
                        { dup = true; break; }
                    }
                    if (!dup) candidates.Add(alt);
                }
                List<string> tried = new List<string>();
                List<string> exes = null;
                WaPackage chosen = null;
                foreach (WaPackage cand in candidates)
                {
                    tried.Add(cand.InstallLocation);
                    List<string> found = new List<string>();
                    try
                    {
                        if (!string.IsNullOrEmpty(cand.InstallLocation) && Directory.Exists(cand.InstallLocation))
                        {
                            foreach (string f in Directory.GetFiles(cand.InstallLocation, "*.exe", SearchOption.TopDirectoryOnly))
                                found.Add(f);
                        }
                    }
                    catch { found.Clear(); }
                    if (found.Count > 0) { exes = found; chosen = cand; break; }
                }
                if (exes == null)
                {
                    error = "no executables found under the package folder(s): "
                        + string.Join("; ", tried.ToArray());
                    return false;
                }
                if (!object.ReferenceEquals(chosen, pkg))
                {
                    // Adopt the working installation so the verify step
                    // and the guard downstream all speak about the same
                    // folder this lock was actually built from.
                    pkg.FullName = chosen.FullName;
                    pkg.FamilyName = chosen.FamilyName;
                    pkg.Version = chosen.Version;
                    pkg.InstallLocation = chosen.InstallLocation;
                    pkg.AppId = chosen.AppId;
                    pkg.Executable = chosen.Executable;
                }
                string ranges = BuildRemoteRanges(allowedTargets);
                dynamic policy = GetPolicy();
                int i = 0;
                foreach (string exe in exes)
                {
                    dynamic rule = NewRule();
                    rule.Name = LockPrefix(pkg.Which) + i;
                    rule.Description = "Jusur lock: this program may reach only the Jusur proxy";
                    rule.ApplicationName = exe;
                    rule.Direction = NET_FW_RULE_DIR_OUT;
                    rule.Action = NET_FW_ACTION_BLOCK;
                    rule.Enabled = true;
                    rule.Profiles = NET_FW_PROFILE_ALL;
                    rule.InterfaceTypes = "All";
                    rule.RemoteAddresses = ranges;
                    policy.Rules.Add(rule);
                    i++;
                }
                return true;
            }
            catch (Exception ex)
            {
                error = ex.Message;
                return false;
            }
        }

        public bool ApplyProxyInboundBlock(out string error)
        {
            error = "";
            try
            {
                RemoveByName(InboundBlockName);
                dynamic policy = GetPolicy();
                dynamic rule = NewRule();
                rule.Name = InboundBlockName;
                rule.Description = "Jusur: block inbound connections to the proxy ports";
                rule.Direction = NET_FW_RULE_DIR_IN;
                rule.Action = NET_FW_ACTION_BLOCK;
                rule.Protocol = NET_FW_IP_PROTOCOL_TCP;
                rule.LocalPorts = _cfg.SocksPort + "," + _cfg.HttpPort;
                rule.Enabled = true;
                rule.Profiles = NET_FW_PROFILE_ALL;
                rule.InterfaceTypes = "All";
                policy.Rules.Add(rule);
                return true;
            }
            catch (Exception ex)
            {
                error = ex.Message;
                return false;
            }
        }

        public bool VerifyPackageLock(WaPackage pkg)
        {
            try
            {
                dynamic policy = GetPolicy();
                int count = 0;
                foreach (object o in (IEnumerable)policy.Rules)
                {
                    dynamic rule = o;
                    string name = (string)rule.Name;
                    if (name == null || !name.StartsWith(LockPrefix(pkg.Which), StringComparison.Ordinal)) continue;
                    if (!(bool)rule.Enabled) return false;
                    if ((int)rule.Action != NET_FW_ACTION_BLOCK) return false;
                    if ((int)rule.Direction != NET_FW_RULE_DIR_OUT) return false;
                    string app = (string)rule.ApplicationName;
                    if (app == null || !app.StartsWith(pkg.InstallLocation, StringComparison.OrdinalIgnoreCase)) return false;
                    count++;
                }
                return count > 0;
            }
            catch { return false; }
        }

        public bool VerifyInboundBlock()
        {
            try
            {
                dynamic policy = GetPolicy();
                foreach (object o in (IEnumerable)policy.Rules)
                {
                    dynamic rule = o;
                    if ((string)rule.Name == InboundBlockName)
                        return (bool)rule.Enabled && (int)rule.Action == NET_FW_ACTION_BLOCK
                            && (int)rule.Direction == NET_FW_RULE_DIR_IN;
                }
                return false;
            }
            catch { return false; }
        }

        public void RemoveByPrefix(string prefix)
        {
            try
            {
                dynamic policy = GetPolicy();
                List<string> names = new List<string>();
                foreach (object o in (IEnumerable)policy.Rules)
                {
                    dynamic rule = o;
                    string name = (string)rule.Name;
                    if (name != null && name.StartsWith(prefix, StringComparison.Ordinal)) names.Add(name);
                }
                foreach (string n in names) { try { policy.Rules.Remove(n); } catch { } }
            }
            catch { }
        }

        public void RemoveByName(string name)
        {
            try
            {
                dynamic policy = GetPolicy();
                try { policy.Rules.Remove(name); } catch { }
            }
            catch { }
        }

        public void RemoveAllLocks()
        {
            RemoveByPrefix("Jusur-Lock-");
            RemoveByName(InboundBlockName);
        }
    }

    public static class AclHelper
    {
        // %ProgramData%\Jusur: SYSTEM + Administrators full control,
        // Users read+execute. Inheritance disabled so the ACL is exact.
        public static bool SetDataDirAcl(string dataDir, out string error)
        {
            error = "";
            try
            {
                DirectoryInfo di = new DirectoryInfo(dataDir);
                if (!di.Exists) di.Create();
                DirectorySecurity sec = new DirectorySecurity();
                sec.SetAccessRuleProtection(true, false);
                InheritanceFlags inherit = InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit;
                sec.AddAccessRule(new FileSystemAccessRule(
                    new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
                    FileSystemRights.FullControl, inherit, PropagationFlags.None, AccessControlType.Allow));
                sec.AddAccessRule(new FileSystemAccessRule(
                    new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
                    FileSystemRights.FullControl, inherit, PropagationFlags.None, AccessControlType.Allow));
                sec.AddAccessRule(new FileSystemAccessRule(
                    new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null),
                    FileSystemRights.ReadAndExecute, inherit, PropagationFlags.None, AccessControlType.Allow));
                di.SetAccessControl(sec);
                return true;
            }
            catch (Exception ex)
            {
                error = ex.Message;
                return false;
            }
        }

        public static bool CheckDataDirAcl(string dataDir)
        {
            try
            {
                DirectoryInfo di = new DirectoryInfo(dataDir);
                DirectorySecurity sec = di.GetAccessControl();
                return sec.AreAccessRulesProtected;
            }
            catch { return false; }
        }
    }
}
