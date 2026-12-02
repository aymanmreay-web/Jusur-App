// Jusur — discovery of the two WhatsApp Store packages without any shell.
// Candidates are collected from three independent sources:
//   (a) the AppX all-user store registry (package full names),
//   (b) a directory scan of C:\Program Files\WindowsApps,
//   (c) the AppModel repository registry (package root folder).
// Collection alone proves nothing: the store keeps STALE entries whose
// folders are gone, and a family also owns neutral/resource SPLIT
// packages (same name, same version) whose folders hold resources only
// — no manifest-carrying app, no executables. So candidates are RANKED
// (main x64 package first, split packages last) and only a VERIFIED
// install location (folder exists AND carries AppxManifest.xml) is
// ever returned. (The first build relied on (c) alone and reported
// both apps "not installed" on a machine where they provably exist;
// the second trusted the store's first answer and picked a split
// package for Beta, so the firewall step found no executables — hence
// ranking + verification.)
using System;
using System.Collections.Generic;
using System.IO;
using System.Xml;
using Microsoft.Win32;

namespace Jusur
{
    public sealed class WaPackage
    {
        public string Which = "";            // beta | normal
        public string FamilyName = "";
        public string FullName = "";
        public string Version = "";
        public string InstallLocation = "";
        public string AppId = "App";
        public string Executable = "";
        public string AppUserModelId { get { return FamilyName + "!" + AppId; } }
    }

    // One possible installation of a package family: a full name plus
    // the folder a source claims it lives in. Ranked and verified by
    // Packages before it may pose as the app.
    public sealed class PackageCandidate
    {
        public string FullName = "";
        public string Root = "";
    }

    public static class Packages
    {
        public const string BetaPackageName = "5319275A.51895FA4EA97F";
        public const string NormalPackageName = "5319275A.WhatsAppDesktop";
        private const string RepositoryPath = @"SOFTWARE\Microsoft\Windows\CurrentVersion\AppModel\Repository\Packages";
        private const string AppxStorePath = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Appx\AppxAllUserStore\Applications";

        public static WaPackage Find(string which)
        {
            List<WaPackage> all = FindAllVerified(which);
            return all.Count > 0 ? all[0] : null;
        }

        // Every verified installation of the family, best first. The
        // firewall lock walks this list when the chosen folder turns
        // out to hold no executables.
        public static List<WaPackage> FindAllVerified(string which)
        {
            string prefix = which == "beta" ? BetaPackageName : NormalPackageName;
            return SelectVerified(which, CollectCandidates(prefix));
        }

        // Rank a candidate list and keep only the verified ones
        // (folder exists AND carries AppxManifest.xml), best first,
        // duplicates by folder removed. Split out from collection so
        // the selftest can drive it against a synthetic folder tree.
        public static List<WaPackage> SelectVerified(string which, List<PackageCandidate> candidates)
        {
            List<WaPackage> found = new List<WaPackage>();
            foreach (PackageCandidate c in RankCandidates(candidates))
            {
                if (!IsVerifiedRoot(c.Root)) continue;
                bool dup = false;
                foreach (WaPackage p in found)
                {
                    if (string.Equals(p.InstallLocation, c.Root, StringComparison.OrdinalIgnoreCase))
                    { dup = true; break; }
                }
                if (dup) continue;
                found.Add(BuildPackage(which, c.FullName, c.Root));
            }
            return found;
        }

        public static bool IsVerifiedRoot(string root)
        {
            if (string.IsNullOrEmpty(root)) return false;
            try
            {
                return Directory.Exists(root)
                    && File.Exists(Path.Combine(root, "AppxManifest.xml"));
            }
            catch { return false; }
        }

        // Candidate tiers: 0 = the main x64 package, 1 = another real
        // architecture, 2 = a neutral/resource split package. A split
        // package shares the family's name and version yet holds only
        // resources, so it must never outrank the app itself.
        public static int CandidateTier(string fullName)
        {
            string[] parts = (fullName ?? "").Split(new char[] { '_' });
            string arch = parts.Length > 2 ? parts[2] : "";
            string resource = parts.Length > 3 ? parts[3] : "";
            if (string.Equals(arch, "neutral", StringComparison.OrdinalIgnoreCase)
                || resource.IndexOf("split", StringComparison.OrdinalIgnoreCase) >= 0)
                return 2;
            if (string.Equals(arch, "x64", StringComparison.OrdinalIgnoreCase)) return 0;
            return 1;
        }

        // Best first: tier ascending, then newest version, then name.
        public static List<PackageCandidate> RankCandidates(List<PackageCandidate> candidates)
        {
            List<PackageCandidate> list = candidates == null
                ? new List<PackageCandidate>()
                : new List<PackageCandidate>(candidates);
            list.Sort(CompareCandidates);
            return list;
        }

        private static int CompareCandidates(PackageCandidate a, PackageCandidate b)
        {
            int t = CandidateTier(a.FullName).CompareTo(CandidateTier(b.FullName));
            if (t != 0) return t;
            int v = CompareFullNames(b.FullName, a.FullName); // newest first
            if (v != 0) return v;
            return string.Compare(b.FullName, a.FullName, StringComparison.OrdinalIgnoreCase);
        }

        private static string WindowsAppsDir
        {
            get
            {
                string pf = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
                if (string.IsNullOrEmpty(pf)) pf = @"C:\Program Files";
                return Path.Combine(pf, "WindowsApps");
            }
        }

        // Collect (full name, claimed root) pairs from all three
        // sources, deduplicated. Nothing here is trusted yet: ranking
        // + verification in SelectVerified decide what is real.
        private static List<PackageCandidate> CollectCandidates(string prefix)
        {
            List<PackageCandidate> list = new List<PackageCandidate>();
            // (a) AppX all-user store: subkey names ARE package full
            // names; the install location is WindowsApps\<FullName> by
            // construction. The store also lists stale versions and
            // split packages — they are filtered later, not here.
            try
            {
                using (RegistryKey key = Registry.LocalMachine.OpenSubKey(AppxStorePath))
                {
                    if (key != null)
                    {
                        foreach (string sub in key.GetSubKeyNames())
                            AddCandidate(list, prefix, sub, Path.Combine(WindowsAppsDir, sub));
                    }
                }
            }
            catch { }
            // (b) Directory scan of WindowsApps for the family prefix.
            try
            {
                string dir = WindowsAppsDir;
                if (Directory.Exists(dir))
                {
                    foreach (string d in Directory.GetDirectories(dir))
                        AddCandidate(list, prefix, Path.GetFileName(d), d);
                }
            }
            catch { }
            // (c) AppModel repository: full names + the recorded root
            // folder (WindowsApps\<FullName> when none is recorded).
            try
            {
                using (RegistryKey key = Registry.LocalMachine.OpenSubKey(RepositoryPath))
                {
                    if (key != null)
                    {
                        foreach (string sub in key.GetSubKeyNames())
                        {
                            string root = null;
                            using (RegistryKey pkgKey = key.OpenSubKey(sub))
                            {
                                if (pkgKey != null) root = pkgKey.GetValue("PackageRootFolder") as string;
                            }
                            AddCandidate(list, prefix, sub,
                                string.IsNullOrEmpty(root) ? Path.Combine(WindowsAppsDir, sub) : root);
                        }
                    }
                }
            }
            catch { }
            return list;
        }

        private static void AddCandidate(List<PackageCandidate> list, string prefix, string fullName, string root)
        {
            if (string.IsNullOrEmpty(fullName) || string.IsNullOrEmpty(root)) return;
            if (!fullName.StartsWith(prefix + "_", StringComparison.OrdinalIgnoreCase)) return;
            foreach (PackageCandidate c in list)
            {
                if (string.Equals(c.FullName, fullName, StringComparison.OrdinalIgnoreCase)
                    && string.Equals(c.Root, root, StringComparison.OrdinalIgnoreCase))
                    return;
            }
            PackageCandidate nc = new PackageCandidate();
            nc.FullName = fullName;
            nc.Root = root;
            list.Add(nc);
        }

        private static WaPackage BuildPackage(string which, string fullName, string root)
        {
            WaPackage pkg = new WaPackage();
            pkg.Which = which;
            pkg.FullName = fullName;
            pkg.InstallLocation = root;
            pkg.FamilyName = FamilyNameOf(fullName);
            pkg.Version = VersionOf(fullName);
            ReadManifest(pkg);
            return pkg;
        }

        // Full name: Name_Version_Architecture_ResourceId_PublisherHash
        // Family:    Name_PublisherHash
        public static string FamilyNameOf(string fullName)
        {
            string[] parts = fullName.Split(new char[] { '_' });
            if (parts.Length < 2) return fullName;
            return parts[0] + "_" + parts[parts.Length - 1];
        }

        public static string VersionOf(string fullName)
        {
            string[] parts = (fullName ?? "").Split(new char[] { '_' });
            return parts.Length > 1 ? parts[1] : "";
        }

        private static int CompareFullNames(string a, string b)
        {
            string[] pa = a.Split(new char[] { '_' });
            string[] pb = b.Split(new char[] { '_' });
            if (pa.Length > 1 && pb.Length > 1)
            {
                Version va, vb;
                if (Version.TryParse(pa[1], out va) && Version.TryParse(pb[1], out vb))
                    return va.CompareTo(vb);
            }
            return string.Compare(a, b, StringComparison.OrdinalIgnoreCase);
        }

        private static void ReadManifest(WaPackage pkg)
        {
            try
            {
                string manifest = Path.Combine(pkg.InstallLocation, "AppxManifest.xml");
                if (!File.Exists(manifest)) return;
                XmlDocument doc = new XmlDocument();
                doc.Load(manifest);
                foreach (XmlNode node in doc.GetElementsByTagName("Application"))
                {
                    XmlElement el = node as XmlElement;
                    if (el == null) continue;
                    string id = el.GetAttribute("Id");
                    string exe = el.GetAttribute("Executable");
                    if (!string.IsNullOrEmpty(id)) pkg.AppId = id;
                    if (!string.IsNullOrEmpty(exe)) pkg.Executable = exe;
                    break;
                }
            }
            catch { /* fallbacks already set */ }
        }

        // Candidate root executables (current + legacy names), present on disk.
        public static List<string> RootExecutableNames(WaPackage pkg)
        {
            List<string> names = new List<string>();
            foreach (string candidate in new string[] { "WhatsApp.Root.exe", "WhatsApp.exe" })
            {
                if (File.Exists(Path.Combine(pkg.InstallLocation, candidate))) names.Add(candidate);
            }
            if (!string.IsNullOrEmpty(pkg.Executable))
            {
                string exe = Path.GetFileName(pkg.Executable);
                if (!names.Contains(exe) && File.Exists(Path.Combine(pkg.InstallLocation, exe)))
                    names.Add(exe);
            }
            return names;
        }

        public static bool IsRootProcess(WaPackage pkg, ProcInfo p)
        {
            string path = p.Path;
            if (string.IsNullOrEmpty(path)) return false;
            if (!path.StartsWith(pkg.InstallLocation, StringComparison.OrdinalIgnoreCase)) return false;
            string name = Path.GetFileName(path);
            return string.Equals(name, "WhatsApp.Root.exe", StringComparison.OrdinalIgnoreCase)
                || string.Equals(name, "WhatsApp.exe", StringComparison.OrdinalIgnoreCase)
                || (!string.IsNullOrEmpty(pkg.Executable) &&
                    string.Equals(name, Path.GetFileName(pkg.Executable), StringComparison.OrdinalIgnoreCase));
        }
    }
}
