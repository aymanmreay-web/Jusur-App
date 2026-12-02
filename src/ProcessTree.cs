// Jusur — process snapshot (Toolhelp), tree walking, window presence, TCP
// connection table. Used by the guard for classification + leak detection.
using System;
using System.Collections.Generic;
using System.Net;
using System.Runtime.InteropServices;
using System.Text;

namespace Jusur
{
    public sealed class ProcInfo
    {
        public int Pid;
        public int ParentPid;
        public string ExeName = "";
        private string _path;
        private bool _pathTried;

        public string Path
        {
            get
            {
                if (!_pathTried)
                {
                    _pathTried = true;
                    _path = ProcessTree.GetProcessPath(Pid) ?? "";
                }
                return _path;
            }
        }
    }

    public sealed class TcpConn
    {
        public int Pid;
        public IPAddress LocalAddress;
        public int LocalPort;
        public IPAddress RemoteAddress;
        public int RemotePort;
        public uint State;
    }

    public static class ProcessTree
    {
        public static List<ProcInfo> Snapshot()
        {
            List<ProcInfo> list = new List<ProcInfo>();
            IntPtr snap = NativeMethods.CreateToolhelp32Snapshot(NativeMethods.TH32CS_SNAPPROCESS, 0);
            if (snap == IntPtr.Zero || snap == new IntPtr(-1)) return list;
            try
            {
                NativeMethods.PROCESSENTRY32 pe = new NativeMethods.PROCESSENTRY32();
                pe.dwSize = (uint)Marshal.SizeOf(typeof(NativeMethods.PROCESSENTRY32));
                if (NativeMethods.Process32FirstW(snap, ref pe))
                {
                    do
                    {
                        list.Add(new ProcInfo
                        {
                            Pid = (int)pe.th32ProcessID,
                            ParentPid = (int)pe.th32ParentProcessID,
                            ExeName = pe.szExeFile ?? ""
                        });
                        pe.dwSize = (uint)Marshal.SizeOf(typeof(NativeMethods.PROCESSENTRY32));
                    }
                    while (NativeMethods.Process32NextW(snap, ref pe));
                }
            }
            finally { NativeMethods.CloseHandle(snap); }
            return list;
        }

        public static string GetProcessPath(int pid)
        {
            IntPtr h = NativeMethods.OpenProcess(NativeMethods.PROCESS_QUERY_LIMITED_INFORMATION, false, (uint)pid);
            if (h == IntPtr.Zero) return null;
            try
            {
                StringBuilder sb = new StringBuilder(1024);
                uint size = (uint)sb.Capacity;
                if (NativeMethods.QueryFullProcessImageName(h, 0, sb, ref size))
                    return sb.ToString();
                return null;
            }
            finally { NativeMethods.CloseHandle(h); }
        }

        public static bool IsAlive(int pid)
        {
            if (pid <= 0) return false;
            IntPtr h = NativeMethods.OpenProcess(NativeMethods.PROCESS_QUERY_LIMITED_INFORMATION, false, (uint)pid);
            if (h == IntPtr.Zero) return false;
            NativeMethods.CloseHandle(h);
            return true;
        }

        // Root plus every descendant (by parent chain in this snapshot).
        public static HashSet<int> TreeOf(int rootPid, List<ProcInfo> snapshot)
        {
            Dictionary<int, List<int>> children = new Dictionary<int, List<int>>();
            foreach (ProcInfo p in snapshot)
            {
                List<int> l;
                if (!children.TryGetValue(p.ParentPid, out l)) { l = new List<int>(); children[p.ParentPid] = l; }
                l.Add(p.Pid);
            }
            HashSet<int> set = new HashSet<int>();
            Queue<int> q = new Queue<int>();
            q.Enqueue(rootPid);
            while (q.Count > 0)
            {
                int cur = q.Dequeue();
                if (!set.Add(cur)) continue;
                List<int> l;
                if (children.TryGetValue(cur, out l))
                    foreach (int c in l) q.Enqueue(c);
            }
            return set;
        }

        // First top-level window owned by the pid, visible or not.
        // Unlike HasRealWindow (a user-presence test), this serves the
        // single-instance handoff: a healthy instance sitting in the
        // tray has its dashboard hidden, yet its window handle exists
        // and its UI thread still answers messages.
        public static IntPtr FindAnyTopWindow(int pid)
        {
            IntPtr found = IntPtr.Zero;
            NativeMethods.EnumWindows(delegate (IntPtr hWnd, IntPtr lParam)
            {
                uint wpid;
                NativeMethods.GetWindowThreadProcessId(hWnd, out wpid);
                if (wpid != (uint)pid) return true;
                if (NativeMethods.GetWindow(hWnd, NativeMethods.GW_OWNER) != IntPtr.Zero) return true;
                found = hWnd;
                return false;
            }, IntPtr.Zero);
            return found;
        }

        public static bool HasRealWindow(int pid)
        {
            bool found = false;
            NativeMethods.EnumWindows(delegate (IntPtr hWnd, IntPtr lParam)
            {
                uint wpid;
                NativeMethods.GetWindowThreadProcessId(hWnd, out wpid);
                if (wpid != (uint)pid) return true;
                if (!NativeMethods.IsWindowVisible(hWnd)) return true;
                if (NativeMethods.GetWindow(hWnd, NativeMethods.GW_OWNER) != IntPtr.Zero) return true;
                if (NativeMethods.GetWindowTextLengthW(hWnd) <= 0) return true;
                found = true;
                return false;
            }, IntPtr.Zero);
            return found;
        }

        // The full command line of another process, or null when it
        // cannot be read (non-Windows host, access denied, exited).
        public static string GetCommandLine(int pid)
        {
            if (Environment.OSVersion.Platform != PlatformID.Win32NT) return null;
            IntPtr h = NativeMethods.OpenProcess(
                NativeMethods.PROCESS_QUERY_INFORMATION | NativeMethods.PROCESS_VM_READ,
                false, (uint)pid);
            if (h == IntPtr.Zero)
                h = NativeMethods.OpenProcess(NativeMethods.PROCESS_QUERY_LIMITED_INFORMATION, false, (uint)pid);
            if (h == IntPtr.Zero) return null;
            try
            {
                int retLen;
                NativeMethods.NtQueryInformationProcess(h, NativeMethods.ProcessCommandLineInformation,
                    IntPtr.Zero, 0, out retLen);
                if (retLen <= 0) return null;
                IntPtr buf = Marshal.AllocHGlobal(retLen + 64);
                try
                {
                    int status = NativeMethods.NtQueryInformationProcess(h,
                        NativeMethods.ProcessCommandLineInformation, buf, retLen + 64, out retLen);
                    if (status != 0) return null;
                    // UNICODE_STRING: Length(2) MaximumLength(2) pad(4) Buffer(8 on x64)
                    ushort len = (ushort)Marshal.ReadInt16(buf);
                    IntPtr strPtr = Marshal.ReadIntPtr(buf, IntPtr.Size == 8 ? 8 : 4);
                    if (strPtr == IntPtr.Zero || len == 0) return null;
                    return Marshal.PtrToStringUni(strPtr, len / 2);
                }
                finally { Marshal.FreeHGlobal(buf); }
            }
            catch { return null; }
            finally { NativeMethods.CloseHandle(h); }
        }

        // Forensic one-liner for a pid: image, parent (pid + image) and a
        // truncated command line. Added 1.0.8: field reports only carried
        // "pid N", so leaks from msedgewebview2 children vs. unrelated
        // Microsoft 365 processes could not be told apart.
        public static string Describe(int pid, List<ProcInfo> snapshot)
        {
            return Describe(pid, snapshot, delegate (int p) { return GetCommandLine(p); });
        }

        public static string Describe(int pid, List<ProcInfo> snapshot, Func<int, string> commandLineOf)
        {
            string image = "?";
            int parent = 0;
            string parentImage = "?";
            if (snapshot != null)
            {
                foreach (ProcInfo p in snapshot)
                    if (p.Pid == pid) { image = p.ExeName; parent = p.ParentPid; break; }
                if (parent > 0)
                    foreach (ProcInfo p in snapshot)
                        if (p.Pid == parent) { parentImage = p.ExeName; break; }
            }
            string cmd = null;
            try { cmd = commandLineOf(pid); } catch { }
            if (string.IsNullOrEmpty(cmd)) cmd = "(unreadable)";
            else if (cmd.Length > 300) cmd = cmd.Substring(0, 300) + "...";
            return "image=" + image + "; parent=" + parent + " (" + parentImage + "); cmd=" + cmd;
        }

        // Pure matcher (selftested): does this command line mention the
        // token (case-insensitive)? Used to tie msedgewebview2.exe
        // processes to an app through the package family name embedded
        // in their --user-data-dir path.
        public static bool CommandLineMentions(string commandLine, string token)
        {
            if (string.IsNullOrEmpty(commandLine) || string.IsNullOrEmpty(token)) return false;
            return commandLine.IndexOf(token, StringComparison.OrdinalIgnoreCase) >= 0;
        }

        // The app's whole process forest: (a) every process running
        // from the package's install folder, (b) the launched root's
        // parent-chain descendants, (c) msedgewebview2.exe processes
        // tied to the package by their command line — WebView2 children
        // are spawned by broker/manager processes and get reparented
        // when intermediates die, so the parent chain alone loses them
        // (owner report 2026-12-02: a direct connection from a process
        // the sweep had never attempted, and orphans outliving a cut).
        public static HashSet<int> ForestOf(WaPackage pkg, List<ProcInfo> snapshot, int rootPid)
        {
            return ForestOf(pkg, snapshot, rootPid,
                delegate (ProcInfo p) { return p.Path; },
                delegate (int pid) { return GetCommandLine(pid); });
        }

        public static HashSet<int> ForestOf(WaPackage pkg, List<ProcInfo> snapshot, int rootPid,
            Func<ProcInfo, string> pathOf, Func<int, string> commandLineOf)
        {
            HashSet<int> set = new HashSet<int>();
            if (pkg == null || snapshot == null) return set;
            foreach (ProcInfo p in snapshot)
            {
                string path = null;
                try { path = pathOf(p); } catch { }
                if (!string.IsNullOrEmpty(path) && !string.IsNullOrEmpty(pkg.InstallLocation)
                    && path.StartsWith(pkg.InstallLocation, StringComparison.OrdinalIgnoreCase))
                    set.Add(p.Pid);
            }
            if (rootPid > 0)
                foreach (int pid in TreeOf(rootPid, snapshot)) set.Add(pid);
            foreach (ProcInfo p in snapshot)
            {
                if (set.Contains(p.Pid)) continue;
                if (!string.Equals(p.ExeName, "msedgewebview2.exe", StringComparison.OrdinalIgnoreCase)) continue;
                string cmd = null;
                try { cmd = commandLineOf(p.Pid); } catch { }
                if (CommandLineMentions(cmd, pkg.FamilyName)) set.Add(p.Pid);
            }
            return set;
        }

        // Kill an explicit pid set (a forest), root last when given.
        public static void KillForest(IEnumerable<int> pids, int rootPid)
        {
            List<int> ordered = new List<int>();
            foreach (int pid in pids) if (pid > 0 && pid != rootPid) ordered.Add(pid);
            if (rootPid > 0) ordered.Add(rootPid);
            foreach (int pid in ordered)
            {
                try
                {
                    System.Diagnostics.Process p = System.Diagnostics.Process.GetProcessById(pid);
                    p.Kill();
                }
                catch { }
            }
        }

        public static void KillTree(int rootPid, List<ProcInfo> snapshot)
        {
            HashSet<int> tree = TreeOf(rootPid, snapshot);
            // Children first, root last.
            List<int> ordered = new List<int>(tree);
            ordered.Sort(delegate (int a, int b)
            {
                if (a == rootPid) return 1;
                if (b == rootPid) return -1;
                return 0;
            });
            foreach (int pid in ordered)
            {
                try
                {
                    System.Diagnostics.Process p = System.Diagnostics.Process.GetProcessById(pid);
                    p.Kill();
                }
                catch { }
            }
        }

        public static List<TcpConn> GetTcpConnections()
        {
            List<TcpConn> result = new List<TcpConn>();
            int size = 0;
            uint rc = NativeMethods.GetExtendedTcpTable(IntPtr.Zero, ref size, false, NativeMethods.AF_INET, NativeMethods.TCP_TABLE_OWNER_PID_ALL, 0);
            if (size <= 0) return result;
            IntPtr buf = Marshal.AllocHGlobal(size);
            try
            {
                rc = NativeMethods.GetExtendedTcpTable(buf, ref size, false, NativeMethods.AF_INET, NativeMethods.TCP_TABLE_OWNER_PID_ALL, 0);
                if (rc != 0) return result;
                int count = Marshal.ReadInt32(buf);
                int rowSize = 24; // MIB_TCPROW_OWNER_PID: 6 DWORDs
                long basePtr = buf.ToInt64() + 4;
                for (int i = 0; i < count; i++)
                {
                    long row = basePtr + (long)i * rowSize;
                    uint state = (uint)Marshal.ReadInt32(new IntPtr(row));
                    uint localAddr = (uint)Marshal.ReadInt32(new IntPtr(row + 4));
                    uint localPort = (uint)Marshal.ReadInt32(new IntPtr(row + 8));
                    uint remoteAddr = (uint)Marshal.ReadInt32(new IntPtr(row + 12));
                    uint remotePort = (uint)Marshal.ReadInt32(new IntPtr(row + 16));
                    uint pid = (uint)Marshal.ReadInt32(new IntPtr(row + 20));
                    result.Add(new TcpConn
                    {
                        Pid = (int)pid,
                        State = state,
                        LocalAddress = DwordToIp(localAddr),
                        LocalPort = DwordToPort(localPort),
                        RemoteAddress = DwordToIp(remoteAddr),
                        RemotePort = DwordToPort(remotePort)
                    });
                }
            }
            finally { Marshal.FreeHGlobal(buf); }
            return result;
        }

        private static IPAddress DwordToIp(uint v)
        {
            return new IPAddress(new byte[]
            {
                (byte)(v & 0xFF), (byte)((v >> 8) & 0xFF), (byte)((v >> 16) & 0xFF), (byte)((v >> 24) & 0xFF)
            });
        }

        private static int DwordToPort(uint v)
        {
            return (int)(((v & 0xFF) << 8) | ((v >> 8) & 0xFF));
        }
    }
}
